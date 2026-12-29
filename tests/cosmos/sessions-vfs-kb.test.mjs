import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import fsPromises from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { CosmosClient } from "../../cosmos/client.ts";
import { CosmosApiError } from "../../cosmos/client-core.ts";
import {
  refreshGitCredentials,
  requestSessionMcpServer,
  updateSessionTag,
} from "../../cosmos/client/agents.ts";
import {
  appendVfsComment,
  applyKbSnapshotToDir,
  commitVfsChanges,
  decodeVfsDownloadStream,
  downloadVfsFiles,
  ensureVfsFileIdentity,
  fetchKbSyncSnapshot,
  fetchVfsChanges,
  fetchVfsContent,
  getKbManifest,
  listLocalKbRemovals,
  listVfsComments,
  listVfsFileVersions,
  listVfsVersionedFiles,
  readVfsFileVersion,
  resolveVfsFileIdentity,
  uploadVfsFile,
  validateKbTargetDir,
  validateVfsPath,
  validateVfsPathPrefix,
  validateVfsScope,
} from "../../cosmos/client/vfs-kb.ts";
import {
  COSMOS_TOOL_TIERS,
  checkCosmosToolCall,
  syncCosmosActiveTools,
} from "../../cosmos/guards.ts";
import { registerCosmosTools } from "../../cosmos/tools.ts";
import {
  MAX_VFS_BINARY_READ_BYTES,
  MAX_VFS_FRAME_BYTES,
  MAX_VFS_PATH_CHARS,
  VFS_COMMENT_KIND,
  VFS_REACTION_OP,
  VFS_TRANSFER_TIMEOUT_MS,
  VFS_UPLOAD_CHUNK_BYTES,
} from "../../cosmos/types/vfs-kb.ts";
import { createCosmosCommandHandler } from "../../cosmos/ui.ts";
import { parseCosmosCommandArgs } from "../../cosmos/ui/hub.ts";
import { runRenameSession } from "../../cosmos/ui/sessions.ts";
import { createVfsKbFlows } from "../../cosmos/ui/vfs-kb.ts";
import {
  isDeniedLlmUploadPath,
  readLocalFileForLlmUpload,
} from "../../cosmos/uploads.ts";
import {
  SYNTHETIC_CREDS,
  SYNTHETIC_IDS,
  makeMockPi,
  makeRpcCtx,
  makeSettings,
  makeSubagentCtx,
  makeTuiCtx,
} from "./helpers.mjs";

async function withAsyncTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const VFS_DOWNLOAD_MIME = "application/vnd.augment.vfs-download+protobuf";
const VFS_UPLOAD_MIME = "application/vnd.augment.vfs-upload";

function makeMockTransport(handlers = {}) {
  const calls = [];
  return {
    calls,
    transport: {
      postJson: async (endpoint, body, opts) => {
        calls.push({ kind: "json", endpoint, body, opts });
        if (typeof handlers.postJson === "function") {
          return handlers.postJson(endpoint, body, opts);
        }
        return {};
      },
      postRaw: async (endpoint, body, opts) => {
        const collected = [];
        if (body instanceof ReadableStream) {
          const reader = body.getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            collected.push(value);
          }
        } else if (typeof body === "string") {
          collected.push(Buffer.from(body, "utf8"));
        } else if (body instanceof Uint8Array) {
          collected.push(body);
        }
        const rawBytes = Buffer.concat(collected.map((c) => Buffer.from(c)));
        calls.push({ kind: "raw", endpoint, bytes: rawBytes, opts });
        if (typeof handlers.postRaw === "function") {
          return handlers.postRaw(endpoint, rawBytes, opts);
        }
        return { contentType: "application/json", bytes: Buffer.from("{}") };
      },
    },
  };
}

// Minimal protobuf encoder helpers for binary download-files golden frames.
function encodeVarint(value) {
  let n = BigInt(value);
  const out = [];
  while (n >= 0x80n) {
    out.push(Number((n & 0x7fn) | 0x80n));
    n >>= 7n;
  }
  out.push(Number(n));
  return Buffer.from(out);
}

function encodeTag(fieldNumber, wireType) {
  return encodeVarint((BigInt(fieldNumber) << 3n) | BigInt(wireType));
}

function encodeBytesField(fieldNumber, payload) {
  const buf = Buffer.from(payload);
  return Buffer.concat([encodeTag(fieldNumber, 2), encodeVarint(buf.byteLength), buf]);
}

function encodeVarintField(fieldNumber, value) {
  return Buffer.concat([encodeTag(fieldNumber, 0), encodeVarint(value)]);
}

function wrapLengthPrefixedFrame(msg) {
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(msg.byteLength, 0);
  return Buffer.concat([prefix, msg]);
}

function encodeFileFrame(fileIndex, seq, size) {
  const header = Buffer.concat([encodeVarintField(1, seq), encodeVarintField(2, size)]);
  return wrapLengthPrefixedFrame(
    Buffer.concat([encodeVarintField(1, fileIndex), encodeBytesField(2, header)]),
  );
}

function encodeChunkFrame(fileIndex, offset, content) {
  const chunk = Buffer.concat([encodeVarintField(1, offset), encodeBytesField(2, content)]);
  return wrapLengthPrefixedFrame(
    Buffer.concat([encodeVarintField(1, fileIndex), encodeBytesField(3, chunk)]),
  );
}

function encodeFileCompleteFrame(fileIndex, sha256Bytes) {
  const done = encodeBytesField(1, sha256Bytes);
  return wrapLengthPrefixedFrame(
    Buffer.concat([encodeVarintField(1, fileIndex), encodeBytesField(4, done)]),
  );
}

function encodeBatchCompleteFrame(fileCount) {
  const done = encodeVarintField(1, fileCount);
  return wrapLengthPrefixedFrame(encodeBytesField(5, done));
}

function sha256Buf(data) {
  return createHash("sha256").update(data).digest();
}

// ---------- Cloud Sessions Extras ----------

test("sessions extras: updateSessionTag set/delete validation, wire body, and agent_id checks", async () => {
  const { calls, transport } = makeMockTransport({
    postJson: async (_endpoint, body) => ({
      agent: { agent_id: body.agent_id, agent_name: "Synth" },
    }),
  });

  const setAgent = await updateSessionTag(transport, {
    agentId: SYNTHETIC_IDS.agent,
    key: "env",
    value: "staging",
  });
  assert.equal(setAgent.agentId, SYNTHETIC_IDS.agent);
  assert.deepEqual(calls[0].body, {
    agent_id: SYNTHETIC_IDS.agent,
    key: "env",
    value: "staging",
    delete: false,
  });
  assert.equal(calls[0].opts.maxRetries, 0);

  await updateSessionTag(transport, {
    agentId: SYNTHETIC_IDS.agent,
    key: "env",
    delete: true,
  });
  assert.deepEqual(calls[1].body, {
    agent_id: SYNTHETIC_IDS.agent,
    key: "env",
    value: "",
    delete: true,
  });

  await assert.rejects(
    () => updateSessionTag(transport, { agentId: SYNTHETIC_IDS.agent, key: "env", value: "x", delete: true }),
    /must be omitted or empty/i,
  );
  await assert.rejects(
    () => updateSessionTag(transport, { agentId: SYNTHETIC_IDS.agent, key: "env", value: "   " }),
    /Invalid value/i,
  );
  await assert.rejects(
    () => updateSessionTag(transport, { agentId: SYNTHETIC_IDS.agent, key: "env", value: "bad\nline" }),
    /Invalid value/i,
  );

  const mismatched = makeMockTransport({
    postJson: async () => ({ agent: { agent_id: "other-agent" } }),
  });
  await assert.rejects(
    () => updateSessionTag(mismatched.transport, { agentId: SYNTHETIC_IDS.agent, key: "k", value: "v" }),
    /mismatched agent_id/i,
  );
});

test("sessions extras: requestSessionMcpServer and refreshGitCredentials invariants", async () => {
  const { calls, transport } = makeMockTransport({
    postJson: async (endpoint) => {
      if (endpoint.endsWith("/request-mcp-server")) return { status: "queued" };
      return {};
    },
    postRaw: async () => ({ status: 200, contentType: "text/plain", bytes: Buffer.alloc(0) }),
  });

  const mcpRes = await requestSessionMcpServer(transport, {
    agentId: SYNTHETIC_IDS.agent,
    mcpConfigId: "mcp-synth-01",
    requestId: "req-synth-01",
  });
  assert.deepEqual(mcpRes, { status: "queued", requestId: "req-synth-01" });
  assert.deepEqual(calls[0].body, {
    agent_id: SYNTHETIC_IDS.agent,
    mcp_config_id: "mcp-synth-01",
    request_id: "req-synth-01",
  });
  assert.equal(calls[0].opts.maxRetries, 0);
  assert.equal(calls[0].opts.timeoutMs, 10_000);

  const daemon140 = "d".repeat(140);
  const gitRes = await refreshGitCredentials(transport, {
    daemonVmId: daemon140,
    owner: "example-org",
    skipCache: true,
    requestId: "req-git-01",
  });
  assert.deepEqual(gitRes, { ok: true, requestId: "req-git-01" });
  assert.equal(calls[1].endpoint, "/cloud-agents/agents/refresh-git-credentials");
  assert.deepEqual(JSON.parse(calls[1].bytes.toString("utf8")), {
    daemon_vm_id: daemon140,
    request_id: "req-git-01",
    skip_cache: true,
    github: { host: "github.com", owner: "example-org" },
  });
  assert.equal(calls[1].opts.timeoutMs, 15_000);
  assert.equal(calls[1].opts.maxRetries, 0);

  // Real CosmosClient: refresh succeeds on empty, plain-text, and JSON 2xx bodies.
  for (const [body, contentType] of [
    ["", "text/plain"],
    ["ok", "text/plain"],
    ['{"status":"ok"}', "application/json"],
  ]) {
    const realClient = new CosmosClient({
      credentials: SYNTHETIC_CREDS,
      fetchImpl: async () => new Response(body, { status: 200, headers: { "Content-Type": contentType } }),
    });
    const okRes = await refreshGitCredentials(realClient.getTransport(), {
      agentId: SYNTHETIC_IDS.agent,
      requestId: "req-git-real",
    });
    assert.deepEqual(okRes, { ok: true, requestId: "req-git-real" });
  }

  // Real CosmosClient cancels a large 2xx stream without pulling any bytes (highWaterMark: 0).
  let pullCount = 0;
  let cancelCount = 0;
  const oversizedStream = new ReadableStream(
    {
      pull(controller) {
        pullCount += 1;
        controller.enqueue(new Uint8Array(8192));
        controller.close();
      },
      cancel() {
        cancelCount += 1;
      },
    },
    { highWaterMark: 0 },
  );
  const streamClient = new CosmosClient({
    credentials: SYNTHETIC_CREDS,
    fetchImpl: async () => new Response(oversizedStream, { status: 200, headers: { "Content-Type": "text/plain" } }),
  });
  const streamRes = await refreshGitCredentials(streamClient.getTransport(), {
    agentId: SYNTHETIC_IDS.agent,
    requestId: "req-git-stream",
  });
  assert.deepEqual(streamRes, { ok: true, requestId: "req-git-stream" });
  assert.equal(pullCount, 0);
  assert.equal(cancelCount, 1);

  await assert.rejects(
    () => refreshGitCredentials(transport, {}),
    /exactly one of agentId or daemonVmId/i,
  );
  await assert.rejects(
    () => refreshGitCredentials(transport, { agentId: "a", daemonVmId: "d" }),
    /exactly one of agentId or daemonVmId/i,
  );
  for (const badField of [
    { daemonVmId: "d".repeat(257) },
    { agentId: "a".repeat(257) },
    { agentId: "a", owner: "x".repeat(257) },
  ]) {
    await assert.rejects(
      () => refreshGitCredentials(transport, badField),
      /exceeds 256 bytes/i,
    );
  }
});

test("cosmos_session_ops: all 7 actions, no unarchive, no host param, attachment sync on set_model", async () => {
  const prompts = [];
  const syncedEntries = [];
  const opsCalls = [];
  const mock = makeMockPi();
  let attached = { agentId: SYNTHETIC_IDS.agent, agentName: "Synth Session" };

  const client = {
    getAgent: async () => ({ agentId: SYNTHETIC_IDS.agent, agentName: "Synth Session", status: "IDLE" }),
    pinSession: async (id) => { opsCalls.push(["pin", id]); },
    unpinSession: async (id) => { opsCalls.push(["unpin", id]); },
    updateSessionConfig: async (p) => { opsCalls.push(["set_model", p.agentId, p.model]); },
    updateSessionTag: async (p) => {
      opsCalls.push(["tag", p.agentId, p.key, p.value, p.delete]);
      return { agentId: p.agentId, agentName: "Synth Session", status: "IDLE" };
    },
    requestSessionMcpServer: async (p) => {
      opsCalls.push(["mcp", p.agentId, p.mcpConfigId, p.requestId]);
      return { status: "queued", requestId: p.requestId ?? "gen-1" };
    },
    refreshGitCredentials: async (p) => {
      opsCalls.push(["git", p.agentId, p.daemonVmId, p.owner, p.skipCache]);
      return { ok: true, requestId: p.requestId ?? "gen-2" };
    },
  };

  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: makeSettings() }),
    clientFactory: async () => client,
    getAttachment: () => attached,
    onAttachment: (entry) => { syncedEntries.push(entry); },
  });

  const tool = mock.state.tools.get("cosmos_session_ops");
  assert.ok(tool);
  const actions = tool.parameters.properties.action.anyOf.map((u) => u.const);
  assert.deepEqual(actions, [
    "pin",
    "unpin",
    "set_model",
    "set_tag",
    "delete_tag",
    "request_mcp_server",
    "refresh_git_credentials",
  ]);
  assert.equal(actions.includes("unarchive"), false);
  assert.equal("host" in tool.parameters.properties, false);

  const ctx = makeTuiCtx({
    ui: {
      approve: async (prompt) => {
        prompts.push(prompt.full);
        return "once";
      },
    },
  });

  assert.equal((await tool.execute("t1", { action: "pin", agentId: SYNTHETIC_IDS.agent }, undefined, undefined, ctx)).isError, undefined);
  assert.equal((await tool.execute("t2", { action: "unpin", agentId: SYNTHETIC_IDS.agent }, undefined, undefined, ctx)).isError, undefined);
  assert.equal((await tool.execute("t3", { action: "set_model", agentId: SYNTHETIC_IDS.agent, model: "model-synth-2" }, undefined, undefined, ctx)).isError, undefined);
  assert.equal((await tool.execute("t4", { action: "set_tag", agentId: SYNTHETIC_IDS.agent, key: "team", value: "core" }, undefined, undefined, ctx)).isError, undefined);
  assert.equal((await tool.execute("t5", { action: "delete_tag", agentId: SYNTHETIC_IDS.agent, key: "team" }, undefined, undefined, ctx)).isError, undefined);
  assert.equal((await tool.execute("t6", { action: "request_mcp_server", agentId: SYNTHETIC_IDS.agent, mcpConfigId: "mcp-1" }, undefined, undefined, ctx)).isError, undefined);
  assert.equal((await tool.execute("t7", { action: "refresh_git_credentials", daemonVmId: SYNTHETIC_IDS.daemon, skipCache: true }, undefined, undefined, ctx)).isError, undefined);

  assert.equal(syncedEntries.length, 1);
  assert.equal(syncedEntries[0].model, "model-synth-2");
  assert.match(prompts[0], /Pin Cosmos Session/);
  assert.match(prompts[0], /Synth Session/);
  assert.match(prompts[6], /github\.com/);
  assert.equal(opsCalls.length, 7);

  const badDelete = await tool.execute(
    "t8",
    { action: "delete_tag", agentId: SYNTHETIC_IDS.agent, key: "team", value: "nope" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(badDelete.isError, true);

  const badXor = await tool.execute(
    "t9",
    { action: "refresh_git_credentials", agentId: SYNTHETIC_IDS.agent, daemonVmId: SYNTHETIC_IDS.daemon },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(badXor.isError, true);
});

// ---------- VFS JSON (all 10 routes) & Path Validation ----------

test("vfs path validation: rejects traversal/drive/backslash/control/overflow and allows exact 1024 chars", () => {
  const rejected = [
    "",
    "/abs",
    "../a",
    "a/../b",
    "./a",
    "a/./b",
    "C:foo",
    "a\\b",
    "a\0b",
    "a\nb",
    "a//b",
    "a".repeat(MAX_VFS_PATH_CHARS + 1),
  ];
  for (const bad of rejected) {
    assert.throws(() => validateVfsPath(bad), `Expected rejection for path ${JSON.stringify(bad)}`);
  }
  assert.equal(validateVfsPath("a".repeat(MAX_VFS_PATH_CHARS)), "a".repeat(MAX_VFS_PATH_CHARS));
  assert.equal(validateVfsPathPrefix("docs/"), "docs/");
  assert.throws(() => validateVfsPathPrefix("/"), /empty|relative/i);
  assert.throws(() => validateVfsPathPrefix("docs//"), /empty segments/i);
  assert.deepEqual(validateVfsScope({ filesystemId: "tenant" }), { filesystemId: "org", spaceId: "" });
  assert.throws(() => validateVfsScope({ filesystemId: "space" }), /spaceId/i);
});

test("vfs json routes: all 10 routes map base64 wire bytes, int64 strings/numbers, mtime, missing ids, and skipped_files rejections", async () => {
  const { calls, transport } = makeMockTransport({
    postJson: async (endpoint, body) => {
      if (endpoint.endsWith("/fetch-changes")) {
        if (body.after_seq === 1) {
          return { latest_seq: 43, changes: [{ path: "docs/b.md", seq: 43, size: 8 }] };
        }
        return {
          latest_seq: "42",
          changes: [{ path: "docs/a.md", seq: "42", size: "12", mtime: 1700000000 }],
        };
      }
      if (endpoint.endsWith("/fetch-content")) {
        return {
          files: [{
            path: "docs/a.md",
            content: Buffer.from("hello", "utf8").toString("base64"),
            seq: "42",
            size: "5",
            mtime: 1700000001,
          }],
        };
      }
      if (endpoint.endsWith("/list-versioned-files")) {
        return { files: [{ path: "docs/a.md", version_count: 3, latest_timestamp: "t1", deleted: false }], next_page_token: "p2" };
      }
      if (endpoint.endsWith("/list-file-versions")) {
        return { versions: [{ timestamp: "t1", seq: "42", size: "5", modified_by: "user" }] };
      }
      if (endpoint.endsWith("/read-file-version")) {
        return {
          content: Buffer.from("old", "utf8").toString("base64"),
          seq: "10",
          size: "3",
          modified_by: "user",
          mtime: 1700000002,
        };
      }
      if (endpoint.endsWith("/commit-changes")) {
        const targetPath = body.file_changes?.[0]?.path;
        if (targetPath === "conflict.md") {
          return { new_seq: 50, skipped_files: [{ path: "conflict.md", reason: "seq_mismatch" }] };
        }
        if (targetPath === "partial-a.md") {
          return { new_seq: 50, skipped_files: [{ path: "partial-a.md", reason: "seq_mismatch" }] };
        }
        if (targetPath === "skip-null.md") return { new_seq: 50, skipped_files: [null] };
        if (targetPath === "skip-str.md") return { new_seq: 50, skipped_files: ["a.md"] };
        if (targetPath === "skip-bad-type.md") return { new_seq: 50, skipped_files: "oops" };
        if (targetPath === "skip-bad-obj.md") return { new_seq: 50, skipped_files: {} };
        if (targetPath === "no-new-seq.md") return { skipped_files: [] };
        if (targetPath === "num-new-seq.md") return { new_seq: 52, skipped_files: [] };
        return { new_seq: "51", skipped_files: [] };
      }
      if (endpoint.endsWith("/ensure-file-identity")) {
        if (body.path === "missing-id.md") return { identity: { current_path: "missing-id.md" } };
        return { identity: { file_id: "fid-1", current_path: "docs/a.md" }, web_app_base_url: "https://tenant-one.augmentcode.com" };
      }
      if (endpoint.endsWith("/resolve-file-identity")) {
        return { identity: { filesystem_id: "user", space_id: "", owner_user_id: "u1", current_path: "docs/a.md", deleted: false }, caller_user_id: "u1" };
      }
      if (endpoint.endsWith("/list-comments")) {
        return {
          events: [
            {
              event_id: "e1",
              comment_id: "c1",
              file_id: "fid-1",
              author_id: "auth-1",
              author_display_name: "Alice Synth",
              created_at: "2026-01-01T00:00:00Z",
              kind: 7,
              reaction_emoji: "👍",
              reaction_op: 1,
            },
          ],
          nextPageToken: "cm-p2",
        };
      }
      if (endpoint.endsWith("/append-comment")) {
        return { event: body.event };
      }
      return {};
    },
  });

  const changes = await fetchVfsChanges(transport, { filesystemId: "user", afterSeq: 0 });
  assert.equal(changes.latestSeq, 42);
  assert.equal(changes.changes[0].path, "docs/a.md");
  assert.equal(changes.changes[0].seq, 42);
  assert.equal(changes.changes[0].size, 12);
  assert.equal(changes.changes[0].mtime, "1700000000");

  const numChanges = await fetchVfsChanges(transport, { filesystemId: "user", afterSeq: 1 });
  assert.equal(numChanges.latestSeq, 43);
  assert.equal(numChanges.changes[0].seq, 43);
  assert.equal(numChanges.changes[0].size, 8);

  const content = await fetchVfsContent(transport, { filesystemId: "user", paths: ["docs/a.md"] });
  assert.deepEqual(Object.keys(content.files[0]).sort(), ["content", "mtime", "path", "seq", "size"]);
  assert.equal(Buffer.from(content.files[0].content).toString("utf8"), "hello");
  assert.equal(content.files[0].seq, 42);
  assert.equal(content.files[0].size, 5);
  assert.equal(content.files[0].mtime, "1700000001");

  const versioned = await listVfsVersionedFiles(transport, { filesystemId: "user", includeDeleted: true, pathPrefix: "docs/" });
  assert.equal(versioned.nextPageToken, "p2");
  assert.equal(versioned.files[0].versionCount, 3);
  assert.equal(calls.at(-1).body.path_prefix, "docs/");

  const versions = await listVfsFileVersions(transport, { filesystemId: "user", path: "docs/a.md" });
  assert.equal(versions.versions[0].seq, 42);
  assert.equal(versions.versions[0].size, 5);

  await readVfsFileVersion(transport, { filesystemId: "user", path: "docs/a.md", timestamp: "t1", seq: 0 });
  assert.equal("seq" in calls.at(-1).body, false, "seq=0 must be omitted from read-file-version body");
  const verRead = await readVfsFileVersion(transport, { filesystemId: "user", path: "docs/a.md", timestamp: "t1", seq: 10 });
  assert.equal(calls.at(-1).body.seq, 10);
  assert.equal(Buffer.from(verRead.content).toString("utf8"), "old");
  assert.equal(verRead.mtime, "1700000002");

  // S1A-Ctx-2: all requested changes skipped -> MUTATION_REJECTED (unambiguous rejection);
  // malformed or partially skipped skipped_files -> CONFLICT (ambiguous, notDispatched unset).
  await assert.rejects(
    () => commitVfsChanges(transport, {
      filesystemId: "user",
      modifiedBy: "user",
      fileChanges: [{ path: "conflict.md", content: Buffer.from("x"), deleted: false, baseSeq: 1 }],
    }),
    (err) => err.code === "MUTATION_REJECTED" && err.notDispatched === undefined,
    "expected MUTATION_REJECTED with notDispatched unset when every change is skipped",
  );
  await assert.rejects(
    () => commitVfsChanges(transport, {
      filesystemId: "user",
      modifiedBy: "user",
      fileChanges: [
        { path: "partial-a.md", content: Buffer.from("x"), deleted: false, baseSeq: 1 },
        { path: "partial-b.md", content: Buffer.from("y"), deleted: false, baseSeq: 1 },
      ],
    }),
    (err) => err.code === "CONFLICT" && err.notDispatched === undefined,
    "expected CONFLICT with notDispatched unset for partial skip",
  );
  for (const badPath of ["skip-null.md", "skip-str.md", "skip-bad-type.md", "skip-bad-obj.md"]) {
    await assert.rejects(
      () => commitVfsChanges(transport, {
        filesystemId: "user",
        modifiedBy: "user",
        fileChanges: [{ path: badPath, content: Buffer.from("x"), deleted: false, baseSeq: 1 }],
      }),
      (err) => err.code === "CONFLICT" && err.notDispatched === undefined,
      `expected CONFLICT for ${badPath}`,
    );
  }
  const committed = await commitVfsChanges(transport, {
    filesystemId: "user",
    modifiedBy: "user",
    fileChanges: [{ path: "ok.md", content: Buffer.from("x"), deleted: false, baseSeq: 1 }],
  });
  assert.equal(committed.newSeq, 51);
  assert.equal(calls.at(-1).body.file_changes[0].content, Buffer.from("x").toString("base64"));

  const numCommitted = await commitVfsChanges(transport, {
    filesystemId: "user",
    modifiedBy: "user",
    fileChanges: [{ path: "num-new-seq.md", content: Buffer.from("x"), deleted: false, baseSeq: 1 }],
  });
  assert.equal(numCommitted.newSeq, 52);

  const noNewSeq = await commitVfsChanges(transport, {
    filesystemId: "user",
    modifiedBy: "user",
    fileChanges: [{ path: "no-new-seq.md", content: Buffer.from("x"), deleted: false, baseSeq: 1 }],
  });
  assert.equal(noNewSeq.newSeq, undefined);
  assert.equal("newSeq" in noNewSeq, false);

  const ensured = await ensureVfsFileIdentity(transport, { filesystemId: "user", path: "docs/a.md" });
  assert.equal(ensured.fileId, "fid-1");
  await assert.rejects(
    () => ensureVfsFileIdentity(transport, { filesystemId: "user", path: "missing-id.md" }),
    /Missing file_id/i,
  );

  const resolved = await resolveVfsFileIdentity(transport, { fileId: "fid-1" });
  assert.equal(resolved.callerUserId, "u1");

  const listed = await listVfsComments(transport, { filesystemId: "user", path: "docs/a.md" });
  assert.equal(listed.events[0].fileId, "fid-1");
  assert.equal(listed.events[0].authorId, "auth-1");
  assert.equal(listed.events[0].authorDisplayName, "Alice Synth");
  assert.equal(listed.events[0].reactionEmoji, "👍");
  assert.equal(listed.events[0].reactionOp, 1);
  assert.equal(listed.nextPageToken, "cm-p2");

  // fileId target sends empty filesystem_id/space_id and writes file_id inside event.
  const appended = await appendVfsComment(transport, {
    fileId: "fid-1",
    event: { kind: VFS_COMMENT_KIND.REACTION, commentId: "c1", reactionEmoji: "🔥", reactionOp: VFS_REACTION_OP.REMOVE },
  });
  assert.equal(calls.at(-1).body.filesystem_id, "");
  assert.equal(calls.at(-1).body.space_id, "");
  assert.equal(calls.at(-1).body.event.file_id, "fid-1");
  assert.equal("path" in calls.at(-1).body.event, false);
  assert.equal(appended.event.reactionEmoji, "🔥");
  assert.equal(appended.event.reactionOp, 2);
  assert.equal(appended.event.fileId, "fid-1");

  // Wire content edge cases: absent content (allowed size=0/omitted, rejected size>0), malformed base64, and >4 MiB decoded.
  const absentOk = makeMockTransport({
    postJson: async () => ({ files: [{ path: "empty.txt", seq: 1, size: 0 }, { path: "omitted.txt", seq: 2 }] }),
  });
  const absentRes = await fetchVfsContent(absentOk.transport, { filesystemId: "user", paths: ["empty.txt", "omitted.txt"] });
  assert.equal(absentRes.files[0].content.byteLength, 0);
  assert.equal(absentRes.files[1].content.byteLength, 0);

  const absentBad = makeMockTransport({
    postJson: async () => ({ files: [{ path: "nonempty.txt", seq: 1, size: 5 }] }),
  });
  await assert.rejects(
    () => fetchVfsContent(absentBad.transport, { filesystemId: "user", paths: ["nonempty.txt"] }),
    /Missing content/i,
  );

  const badB64 = makeMockTransport({
    postJson: async () => ({ files: [{ path: "bad.txt", seq: 1, content: "!!!not-base64!!!" }] }),
  });
  await assert.rejects(
    () => fetchVfsContent(badB64.transport, { filesystemId: "user", paths: ["bad.txt"] }),
    /Invalid base64/i,
  );
  const badVerB64 = makeMockTransport({
    postJson: async () => ({ content: "not valid!", seq: 1, size: 3 }),
  });
  await assert.rejects(
    () => readVfsFileVersion(badVerB64.transport, { filesystemId: "user", path: "bad.txt", timestamp: "t1" }),
    /Invalid base64/i,
  );

  // Regression for A-16 regex stack overflow: > 4 MiB decoded base64 succeeds cleanly.
  const bigBytes = Buffer.alloc(4 * 1024 * 1024 + 128, 0x41);
  const bigB64 = bigBytes.toString("base64");
  const bigTransport = makeMockTransport({
    postJson: async () => ({ files: [{ path: "big.bin", seq: 1, size: bigBytes.byteLength, content: bigB64 }] }),
  });
  const bigRes = await fetchVfsContent(bigTransport.transport, { filesystemId: "user", paths: ["big.bin"] });
  assert.equal(bigRes.files[0].content.byteLength, bigBytes.byteLength);
});

// ---------- VFS Comments: All 7 Wire Kinds + Prompt Action Matching + Destructive Split ----------

test("vfs comments: all 7 wire kinds golden serialized bodies, binary read, author metadata, leak-free acks, and destructive delete checks", async () => {
  const sent = [];
  const prompts = [];
  const mock = makeMockPi();
  const wireBodies = [];
  const rawCommentTransport = makeMockTransport({
    postJson: async (endpoint, body) => {
      if (endpoint.endsWith("/append-comment")) {
        wireBodies.push(body);
        return { event: { ...body.event, event_id: "ev-1", comment_id: body.event.comment_id ?? "c-new", created_at: "2026-01-01T00:00:00Z" } };
      }
      return {};
    },
  });

  // Direct wire serialization checks for all 7 kinds + reply.
  const wireCases = [
    {
      label: "kind 1 create (fileId)",
      params: { fileId: "fid-1", event: { kind: 1, body: "Root comment" } },
      expected: { filesystem_id: "", space_id: "", event: { kind: 1, file_id: "fid-1", body: "Root comment" } },
    },
    {
      label: "kind 1 reply (fileId + parentId)",
      params: { fileId: "fid-1", event: { kind: 1, parentId: "c1", body: "Reply text" } },
      expected: { filesystem_id: "", space_id: "", event: { kind: 1, parent_id: "c1", file_id: "fid-1", body: "Reply text" } },
    },
    {
      label: "kind 2 edit (path)",
      params: { filesystemId: "user", path: "docs/note.md", event: { kind: 2, commentId: "c1", body: "Edited text" } },
      expected: { filesystem_id: "user", space_id: "", event: { kind: 2, comment_id: "c1", path: "docs/note.md", body: "Edited text" } },
    },
    {
      label: "kind 3 resolve",
      params: { filesystemId: "user", path: "docs/note.md", event: { kind: 3, commentId: "c1" } },
      expected: { filesystem_id: "user", space_id: "", event: { kind: 3, comment_id: "c1", path: "docs/note.md" } },
    },
    {
      label: "kind 4 delete (fileId)",
      params: { fileId: "fid-1", event: { kind: 4, commentId: "c1" } },
      expected: { filesystem_id: "", space_id: "", event: { kind: 4, comment_id: "c1", file_id: "fid-1" } },
    },
    {
      label: "kind 5 reanchor",
      params: { filesystemId: "user", path: "docs/note.md", event: { kind: 5, commentId: "c1", anchor: { line: 4 } } },
      expected: { filesystem_id: "user", space_id: "", event: { kind: 5, comment_id: "c1", path: "docs/note.md", anchor: { line: 4 } } },
    },
    {
      label: "kind 6 reopen",
      params: { filesystemId: "user", path: "docs/note.md", event: { kind: 6, commentId: "c1" } },
      expected: { filesystem_id: "user", space_id: "", event: { kind: 6, comment_id: "c1", path: "docs/note.md" } },
    },
    {
      label: "kind 7 reaction add",
      params: { filesystemId: "user", path: "docs/note.md", event: { kind: 7, commentId: "c1", reactionEmoji: "👍", reactionOp: 1 } },
      expected: { filesystem_id: "user", space_id: "", event: { kind: 7, comment_id: "c1", path: "docs/note.md", reaction_emoji: "👍", reaction_op: 1 } },
    },
  ];
  for (const wc of wireCases) {
    await appendVfsComment(rawCommentTransport.transport, wc.params);
    assert.deepEqual(wireBodies.at(-1), wc.expected, `wire mismatch for ${wc.label}`);
  }

  // path + fileId together rejected.
  await assert.rejects(
    () => appendVfsComment(rawCommentTransport.transport, {
      fileId: "fid-1",
      path: "docs/note.md",
      event: { kind: 1, body: "nope" },
    }),
    /Cannot combine fileId/i,
  );

  const leakBody = `LEAK_BODY_CANARY <<<END_UNTRUSTED_VFS_COMMENTS>>> ${"Z".repeat(600)}`;
  const leakAnchor = { secret_anchor: "LEAK_ANCHOR_CANARY", pad: "Q".repeat(600) };
  let changeEntries = [{ path: "docs/note.md", seq: 7, size: 11, deleted: false }];
  let readBytes = Buffer.from("secret-body", "utf8");
  let verBytes = Buffer.from("old-body", "utf8");

  const client = {
    fetchVfsChanges: async () => ({ latestSeq: 7, changes: changeEntries }),
    fetchVfsContent: async () => ({ files: [{ path: "docs/note.md", content: readBytes, seq: 7 }] }),
    readVfsFileVersion: async () => ({ content: verBytes, seq: 5, size: verBytes.byteLength, modifiedBy: "user" }),
    listVfsComments: async () => ({
      events: [{
        commentId: "c1",
        fileId: "fid-1",
        authorId: "auth-99",
        authorDisplayName: "Bob Reviewer",
        createdAt: "2026-01-02T03:04:05Z",
        kind: 7,
        body: "nice",
        reactionEmoji: "👍",
        reactionOp: 1,
      }],
    }),
    appendVfsComment: async (p) => {
      sent.push(p);
      return {
        event: {
          ...p.event,
          eventId: "ev-ack-1",
          commentId: p.event.commentId ?? "c-ack-1",
          createdAt: "2026-01-02T03:04:05Z",
          body: leakBody,
          anchor: leakAnchor,
        },
      };
    },
    commitVfsChanges: async (p) => {
      sent.push(p);
      return { newSeq: 8 };
    },
  };

  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: makeSettings({ enableDestructiveAdminTools: true }) }),
    clientFactory: async () => client,
  });

  const ctx = makeTuiCtx({
    ui: {
      approve: async (prompt) => {
        prompts.push(prompt);
        return "once";
      },
    },
  });

  // Verify cosmos_vfs_read frames text, decodes UTF-8, handles binary content, and renders real author fields.
  const vfsRead = mock.state.tools.get("cosmos_vfs_read");
  const readRes = await vfsRead.execute("r1", { action: "read", filesystemId: "user", path: "docs/note.md" }, undefined, undefined, ctx);
  assert.equal("content" in readRes.details.files[0], false);
  assert.equal(readRes.details.files[0].binary, false);
  assert.match(readRes.details.files[0].contentText, /UNTRUSTED/i);
  assert.match(readRes.details.files[0].contentText, /secret-body/);

  readBytes = Buffer.from([0xff, 0xfe, 0x00, 0x80]);
  verBytes = Buffer.from([0xff, 0xfe, 0x00, 0x80]);
  const binRead = await vfsRead.execute("r1-bin", { action: "read", filesystemId: "user", path: "docs/note.md" }, undefined, undefined, ctx);
  assert.equal(binRead.details.files[0].binary, true);
  assert.match(binRead.details.files[0].contentText, /\[binary content: 4 bytes\]/);
  const binVer = await vfsRead.execute("r2-bin", { action: "read_version", filesystemId: "user", path: "docs/note.md", timestamp: "t1" }, undefined, undefined, ctx);
  assert.equal(binVer.details.binary, true);
  assert.match(binVer.details.contentText, /\[binary content: 4 bytes\]/);

  const cmRes = await vfsRead.execute("r3", { action: "comments", filesystemId: "user", path: "docs/note.md" }, undefined, undefined, ctx);
  assert.match(cmRes.details.commentsText, /UNTRUSTED/i);
  assert.match(cmRes.details.commentsText, /author=Bob Reviewer/);
  assert.match(cmRes.details.commentsText, /reactionOp=1/);

  const vfsWrite = mock.state.tools.get("cosmos_vfs_write");
  const cases = [
    { params: { fileId: "fid-1", kind: 1, body: "Root comment" }, expectedLabel: "Create VFS comment", expectedKind: 1 },
    { params: { fileId: "fid-1", kind: 1, parentId: "c1", body: "Reply text" }, expectedLabel: "Reply to VFS comment", expectedKind: 1 },
    { params: { filesystemId: "user", path: "docs/note.md", kind: 2, commentId: "c1", body: "Edited text" }, expectedLabel: "Edit VFS comment", expectedKind: 2 },
    { params: { filesystemId: "user", kind: 3, commentId: "c1" }, expectedLabel: "Resolve VFS comment", expectedKind: 3 },
    { params: { filesystemId: "user", kind: 5, commentId: "c1", anchorJson: '{"line":4}' }, expectedLabel: "Reanchor VFS comment", expectedKind: 5 },
    { params: { filesystemId: "user", kind: 6, commentId: "c1" }, expectedLabel: "Reopen VFS comment", expectedKind: 6 },
    { params: { filesystemId: "user", kind: 7, commentId: "c1", reactionEmoji: "👍", reactionOp: 1 }, expectedLabel: "Add VFS reaction", expectedKind: 7 },
    { params: { filesystemId: "user", kind: 7, commentId: "c1", reactionEmoji: "👍", reactionOp: 2 }, expectedLabel: "Remove VFS reaction", expectedKind: 7 },
  ];

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i];
    const res = await vfsWrite.execute(
      `cw-${i}`,
      { action: "append_comment", ...tc.params },
      undefined,
      undefined,
      ctx,
    );
    assert.equal(res.isError, undefined, `Case ${tc.expectedLabel} failed: ${res.content[0].text}`);
    assert.match(prompts.at(-1).full, new RegExp(tc.expectedLabel));
    assert.equal(sent.at(-1).event.kind, tc.expectedKind);
    // Remote body and anchor must NEVER leak into content text or details.
    const serialized = JSON.stringify({ content: res.content, details: res.details });
    assert.equal(serialized.includes("LEAK_BODY_CANARY"), false, "append_comment leaked remote body");
    assert.equal(serialized.includes("LEAK_ANCHOR_CANARY"), false, "append_comment leaked remote anchor");
  }

  // Kind 2 empty body and kind 5 missing anchorJson rejected.
  const emptyEdit = await vfsWrite.execute(
    "cw-empty-edit",
    { action: "append_comment", filesystemId: "user", path: "docs/note.md", kind: 2, commentId: "c1", body: "" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(emptyEdit.isError, true);
  assert.match(emptyEdit.content[0].text, /non-empty body/i);

  const missingAnchor = await vfsWrite.execute(
    "cw-no-anchor",
    { action: "append_comment", filesystemId: "user", kind: 5, commentId: "c1" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(missingAnchor.isError, true);
  assert.match(missingAnchor.content[0].text, /anchorJson/i);

  // Kind 4 (DELETED) must be rejected by cosmos_vfs_write.
  const delBlocked = await vfsWrite.execute(
    "cw-del",
    { action: "append_comment", filesystemId: "user", kind: 4, commentId: "c1" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(delBlocked.isError, true);
  assert.match(delBlocked.content[0].text, /cosmos_delete_resource/);
  assert.match(delBlocked.content[0].text, /vfs_comment/);

  // cosmos_delete_resource handles vfs_comment (kind 4) without leaking remote body/anchor.
  const delTool = mock.state.tools.get("cosmos_delete_resource");
  const delCommentRes = await delTool.execute(
    "dc-1",
    { resourceType: "vfs_comment", id: "c1", filesystemId: "user", vfsPath: "docs/note.md" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(delCommentRes.isError, undefined);
  assert.match(prompts.at(-1).full, /DESTRUCTIVE — CANNOT BE UNDONE/);
  assert.equal(sent.at(-1).event.kind, VFS_COMMENT_KIND.DELETED);
  const delSerialized = JSON.stringify({ content: delCommentRes.content, details: delCommentRes.details });
  assert.equal(delSerialized.includes("LEAK_BODY_CANARY"), false, "vfs_comment delete leaked remote body");
  assert.equal(delSerialized.includes("LEAK_ANCHOR_CANARY"), false, "vfs_comment delete leaked remote anchor");

  // vfs_file delete refuses non-matching path, deleted entry, and seq <= 0.
  for (const badChanges of [
    [{ path: "docs/other.md", seq: 7, size: 1, deleted: false }],
    [{ path: "docs/note.md", seq: 7, size: 1, deleted: true }],
    [{ path: "docs/note.md", seq: 0, size: 1, deleted: false }],
  ]) {
    changeEntries = badChanges;
    const badDel = await delTool.execute(
      "df-bad",
      { resourceType: "vfs_file", id: "docs/note.md", filesystemId: "user" },
      undefined,
      undefined,
      ctx,
    );
    assert.equal(badDel.isError, true, `expected delete refusal for ${JSON.stringify(badChanges)}`);
  }

  // Happy path via fetchVfsChanges + destructive compact prompt includes scope, exact path, and baseSeq.
  changeEntries = [{ path: "docs/note.md", seq: 7, size: 11, deleted: false }];
  const delFileRes = await delTool.execute(
    "df-1",
    { resourceType: "vfs_file", id: "docs/note.md", filesystemId: "user" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(delFileRes.isError, undefined);
  assert.match(prompts.at(-1).full, /DESTRUCTIVE — CANNOT BE UNDONE/);
  assert.match(prompts.at(-1).compact, /Scope: "user"/);
  assert.match(prompts.at(-1).compact, /Path: "docs\/note\.md"/);
  assert.match(prompts.at(-1).compact, /Base Seq: 7/);
  assert.equal(sent.at(-1).fileChanges[0].deleted, true);
  assert.equal(sent.at(-1).fileChanges[0].baseSeq, 7);
});

// ---------- VFS Binary downloadVfsFiles / decodeVfsDownloadStream ----------

test("vfs binary download: valid multi-file stream, fileId selector, and every framing/integrity rejection", async () => {
  const f0 = Buffer.from("first-file-bytes", "utf8");
  const f1 = Buffer.from("second-file-bytes-longer", "utf8");
  const validStream = Buffer.concat([
    encodeFileFrame(0, 3, f0.byteLength),
    encodeChunkFrame(0, 0, f0.subarray(0, 6)),
    encodeChunkFrame(0, 6, f0.subarray(6)),
    encodeFileCompleteFrame(0, sha256Buf(f0)),
    encodeFileFrame(1, 9, f1.byteLength),
    encodeChunkFrame(1, 0, f1),
    encodeFileCompleteFrame(1, sha256Buf(f1)),
    encodeBatchCompleteFrame(2),
  ]);

  const decoded = decodeVfsDownloadStream(
    validStream,
    [{ path: "a.txt", seq: 3 }, { path: "b.txt" }],
    1024,
  );
  assert.equal(decoded.length, 2);
  assert.deepEqual(Buffer.from(decoded[0].content), f0);
  assert.deepEqual(Buffer.from(decoded[1].content), f1);

  // fileId selector sends empty outer filesystem_id and space_id and uses 600s transfer timeout.
  const single = Buffer.concat([
    encodeFileFrame(0, 1, f0.byteLength),
    encodeChunkFrame(0, 0, f0),
    encodeFileCompleteFrame(0, sha256Buf(f0)),
    encodeBatchCompleteFrame(1),
  ]);
  const { calls, transport } = makeMockTransport({
    postRaw: async () => ({ contentType: VFS_DOWNLOAD_MIME, bytes: single }),
  });
  const byId = await downloadVfsFiles(transport, { files: [{ fileId: "fid-99" }] });
  assert.equal(byId[0].fileId, "fid-99");
  assert.equal(VFS_TRANSFER_TIMEOUT_MS, 600_000);
  assert.equal(calls[0].opts.timeoutMs, 600_000);
  const reqBody = JSON.parse(calls[0].bytes.toString("utf8"));
  assert.equal(reqBody.filesystem_id, "");
  assert.equal(reqBody.space_id, "");
  assert.deepEqual(reqBody.files, [{ file_id: "fid-99" }]);

  // Real CosmosClient with fake fetch: exact-limit file, empty file with maxBytes: 0, MIME exact/param/suffix.
  const exactClient = new CosmosClient({
    credentials: SYNTHETIC_CREDS,
    fetchImpl: async () => new Response(single, { status: 200, headers: { "Content-Type": VFS_DOWNLOAD_MIME } }),
  });
  const exactRes = await downloadVfsFiles(exactClient.getTransport(), {
    files: [{ fileId: "fid-exact" }],
    maxBytes: f0.byteLength,
  });
  assert.deepEqual(Buffer.from(exactRes[0].content), f0);

  const emptyStream = Buffer.concat([
    encodeFileFrame(0, 1, 0),
    encodeFileCompleteFrame(0, sha256Buf(Buffer.alloc(0))),
    encodeBatchCompleteFrame(1),
  ]);
  const emptyClient = new CosmosClient({
    credentials: SYNTHETIC_CREDS,
    fetchImpl: async () => new Response(emptyStream, { status: 200, headers: { "Content-Type": `${VFS_DOWNLOAD_MIME}; charset=utf-8` } }),
  });
  const emptyRes = await downloadVfsFiles(emptyClient.getTransport(), {
    files: [{ fileId: "fid-empty" }],
    maxBytes: 0,
  });
  assert.equal(emptyRes[0].content.byteLength, 0);

  const suffixMimeClient = new CosmosClient({
    credentials: SYNTHETIC_CREDS,
    fetchImpl: async () => new Response(single, { status: 200, headers: { "Content-Type": `${VFS_DOWNLOAD_MIME}-extra` } }),
  });
  await assert.rejects(
    () => downloadVfsFiles(suffixMimeClient.getTransport(), { files: [{ fileId: "fid-99" }] }),
    /content-type/i,
  );

  // Frame > MAX_VFS_FRAME_BYTES
  const hugePrefix = Buffer.alloc(4);
  hugePrefix.writeUInt32BE(MAX_VFS_FRAME_BYTES + 1, 0);
  assert.throws(() => decodeVfsDownloadStream(hugePrefix, [{ path: "a.txt" }], 1024), /Invalid frame length/i);

  // seq === 0
  assert.throws(
    () => decodeVfsDownloadStream(Buffer.concat([encodeFileFrame(0, 0, 1), encodeBatchCompleteFrame(1)]), [{ path: "a.txt" }], 1024),
    /Invalid file seq/i,
  );

  // requested-seq mismatch
  assert.throws(
    () => decodeVfsDownloadStream(single, [{ path: "a.txt", seq: 99 }], 1024),
    /seq mismatch/i,
  );

  // empty chunk
  assert.throws(
    () => decodeVfsDownloadStream(
      Buffer.concat([encodeFileFrame(0, 1, 0), encodeChunkFrame(0, 0, Buffer.alloc(0)), encodeFileCompleteFrame(0, sha256Buf(Buffer.alloc(0))), encodeBatchCompleteFrame(1)]),
      [{ path: "a.txt" }],
      1024,
    ),
    /Invalid chunk length/i,
  );

  // chunk > 256 KiB (frame must fit within MAX_VFS_FRAME_BYTES = 262_400)
  const oversizedChunk = Buffer.alloc(VFS_UPLOAD_CHUNK_BYTES + 1, 65);
  assert.throws(
    () => decodeVfsDownloadStream(
      Buffer.concat([encodeFileFrame(0, 1, oversizedChunk.byteLength), encodeChunkFrame(0, 0, oversizedChunk)]),
      [{ path: "a.txt" }],
      MAX_VFS_FRAME_BYTES * 2,
    ),
    /Invalid chunk length/i,
  );

  // declared-size overflow
  assert.throws(
    () => decodeVfsDownloadStream(
      Buffer.concat([encodeFileFrame(0, 1, 2), encodeChunkFrame(0, 0, Buffer.from("abc"))]),
      [{ path: "a.txt" }],
      1024,
    ),
    /overflows declared file size/i,
  );

  // final byte count mismatch
  assert.throws(
    () => decodeVfsDownloadStream(
      Buffer.concat([encodeFileFrame(0, 1, 5), encodeChunkFrame(0, 0, Buffer.from("ab")), encodeFileCompleteFrame(0, sha256Buf(Buffer.from("ab"))), encodeBatchCompleteFrame(1)]),
      [{ path: "a.txt" }],
      1024,
    ),
    /Incomplete file bytes/i,
  );

  // SHA-256 mismatch
  assert.throws(
    () => decodeVfsDownloadStream(
      Buffer.concat([encodeFileFrame(0, 1, f0.byteLength), encodeChunkFrame(0, 0, f0), encodeFileCompleteFrame(0, Buffer.alloc(32, 0xaa)), encodeBatchCompleteFrame(1)]),
      [{ path: "a.txt" }],
      1024,
    ),
    /SHA-256 verification failed/i,
  );

  // truncated frame
  assert.throws(
    () => decodeVfsDownloadStream(single.subarray(0, 10), [{ path: "a.txt" }], 1024),
    /Truncated frame/i,
  );

  // trailing bytes after batch_complete
  assert.throws(
    () => decodeVfsDownloadStream(Buffer.concat([single, Buffer.from([1, 2])]), [{ path: "a.txt" }], 1024),
    /trailing bytes/i,
  );

  // file count mismatch
  const badCount = Buffer.concat([
    encodeFileFrame(0, 1, f0.byteLength),
    encodeChunkFrame(0, 0, f0),
    encodeFileCompleteFrame(0, sha256Buf(f0)),
    encodeBatchCompleteFrame(2),
  ]);
  assert.throws(() => decodeVfsDownloadStream(badCount, [{ path: "a.txt" }], 1024), /file_count mismatch/i);
});

// ---------- VFS Chunked uploadVfsFile ----------

test("vfs chunked upload: multi-chunk (>256 KiB), baseSeq=-1 allowed / 0 rejected, base64 & byte-array sha256 verified", async () => {
  const payload = Buffer.alloc(VFS_UPLOAD_CHUNK_BYTES + 1234, 0x5a);
  const digest = sha256Buf(payload);

  const b64Transport = makeMockTransport({
    postRaw: async () => ({
      contentType: "application/json",
      bytes: Buffer.from(JSON.stringify({ file_id: "fid-u1", seq: "4", size: String(payload.byteLength), sha256: digest.toString("base64") })),
    }),
  });
  const resB64 = await uploadVfsFile(b64Transport.transport, {
    filesystemId: "user",
    path: "big.bin",
    baseSeq: -1,
    bytes: payload,
    modifiedBy: "user",
  });
  assert.equal(resB64.seq, 4);
  assert.equal(resB64.size, payload.byteLength);
  assert.equal(b64Transport.calls[0].opts.contentType, VFS_UPLOAD_MIME);
  assert.equal(b64Transport.calls[0].opts.duplex, "half");
  assert.equal(b64Transport.calls[0].opts.maxRetries, 0);
  assert.equal(b64Transport.calls[0].opts.timeoutMs, 600_000);
  const rawSent = b64Transport.calls[0].bytes;
  const hdrLen = rawSent.readUInt32BE(0);
  const hdr = JSON.parse(rawSent.subarray(4, 4 + hdrLen).toString("utf8"));
  assert.equal(hdr.base_seq, -1);
  assert.equal(hdr.declared_size, payload.byteLength);
  assert.equal(hdr.agent_id, "");
  assert.deepEqual(rawSent.subarray(4 + hdrLen), payload);

  const arrTransport = makeMockTransport({
    postRaw: async () => ({
      contentType: "application/json",
      bytes: Buffer.from(JSON.stringify({ file_id: "fid-u1", seq: 5, size: payload.byteLength, sha256: [...digest] })),
    }),
  });
  const resArr = await uploadVfsFile(arrTransport.transport, {
    filesystemId: "user",
    path: "big.bin",
    baseSeq: 4,
    bytes: payload,
    modifiedBy: "user",
  });
  assert.equal(resArr.sha256Hex, digest.toString("hex"));

  const missingFileId = makeMockTransport({
    postRaw: async () => ({
      contentType: "application/json",
      bytes: Buffer.from(JSON.stringify({ seq: 4, size: payload.byteLength, sha256: digest.toString("base64") })),
    }),
  });
  await assert.rejects(
    () => uploadVfsFile(missingFileId.transport, { filesystemId: "user", path: "big.bin", baseSeq: -1, bytes: payload, modifiedBy: "user" }),
    /Missing file_id/i,
  );

  // HTTP 400 yields safe stale-baseSeq hint without echoing server error body.
  const stale400Canary = "RAW_400_BODY_CANARY_XYZ";
  const http400 = makeMockTransport({
    postRaw: async () => {
      throw new CosmosApiError({
        message: stale400Canary,
        status: 400,
        code: "API_ERROR",
        retryable: false,
        endpoint: "/cloud-agents/vfs/upload-file",
      });
    },
  });
  await assert.rejects(
    () => uploadVfsFile(http400.transport, { filesystemId: "user", path: "big.bin", baseSeq: 3, bytes: payload, modifiedBy: "user" }),
    (err) =>
      err instanceof CosmosApiError &&
      err.status === 400 &&
      /rejected; baseSeq may be stale, re-read the file and retry/i.test(err.message) &&
      !err.message.includes(stale400Canary),
  );

  await assert.rejects(
    () => uploadVfsFile(b64Transport.transport, { filesystemId: "user", path: "big.bin", baseSeq: 0, bytes: payload, modifiedBy: "user" }),
    /baseSeq.*0 is rejected/i,
  );

  const badSha = makeMockTransport({
    postRaw: async () => ({
      contentType: "application/json",
      bytes: Buffer.from(JSON.stringify({ file_id: "fid-u1", seq: 6, size: payload.byteLength, sha256: Buffer.alloc(32, 1).toString("base64") })),
    }),
  });
  await assert.rejects(
    () => uploadVfsFile(badSha.transport, { filesystemId: "user", path: "big.bin", baseSeq: -1, bytes: payload, modifiedBy: "user" }),
    /SHA-256 verification failed/i,
  );
});

// ---------- KB Sync ----------

test("kb sync: manifest, malformed snapshot rejections, empty/delete-only guard, mixed atomic publish, targetDir restrictions", async () => {
  const mTransport = makeMockTransport({
    postJson: async () => ({ manifest: { version: "v1", sha256: "abc" } }),
  });
  assert.deepEqual(await getKbManifest(mTransport.transport), { version: "v1", sha256: "abc" });

  // Missing/non-array files
  await assert.rejects(
    () => fetchKbSyncSnapshot(makeMockTransport({ postJson: async () => ({ version: "v1", files: "bad" }) }).transport),
    /"files" must be an array/i,
  );

  // Malformed base64 in deleted tombstone rejects entire snapshot
  await assert.rejects(
    () => fetchKbSyncSnapshot(makeMockTransport({
      postJson: async () => ({
        version: "v1",
        files: [
          { path: "ok.md", content: Buffer.from("ok").toString("base64"), deleted: false },
          { path: "gone.md", content: "!!!not-base64!!!", deleted: true },
        ],
      }),
    }).transport),
    /Invalid base64/i,
  );

  // Bad path rejects entire snapshot
  await assert.rejects(
    () => fetchKbSyncSnapshot(makeMockTransport({
      postJson: async () => ({
        version: "v1",
        files: [{ path: "../escape.md", content: Buffer.from("x").toString("base64"), deleted: false }],
      }),
    }).transport),
    /segments are not allowed/i,
  );

  // Reserved .kb-state / .kb-state/x and file/dir collision foo + foo/bar rejected.
  for (const files of [
    [{ path: ".kb-state", content: Buffer.from("x").toString("base64"), deleted: false }],
    [{ path: ".kb-state/x", content: Buffer.from("x").toString("base64"), deleted: false }],
    [
      { path: "foo", content: Buffer.from("x").toString("base64"), deleted: false },
      { path: "foo/bar", content: Buffer.from("y").toString("base64"), deleted: false },
    ],
  ]) {
    await assert.rejects(
      () => fetchKbSyncSnapshot(makeMockTransport({
        postJson: async () => ({ version: "v1", files }),
      }).transport),
      /reserved path|collision/i,
    );
  }

  await withAsyncTempDir("omp-kb-sync-", async (root) => {
    const cwd = path.join(root, "workspace");
    const cwdLink = path.join(root, "workspace-link");
    const kbDir = path.join(cwd, "kb");
    fs.mkdirSync(kbDir, { recursive: true });
    fs.symlinkSync(cwd, cwdLink);
    fs.writeFileSync(path.join(kbDir, "keep-old.md"), "old-content", "utf8");
    fs.writeFileSync(path.join(kbDir, "remove-me.md"), "gone-soon", "utf8");
    fs.symlinkSync(path.join(root, "dangling-target"), path.join(kbDir, "extra-link"));
    fs.writeFileSync(path.join(kbDir, ".kb-state"), JSON.stringify({ version: "v0" }), "utf8");

    const emptySnap = { version: "v2", files: [], nonDeletedCount: 0, totalBytes: 0 };
    const delOnlySnap = {
      version: "v2",
      files: [{ path: "keep-old.md", deleted: true, content: new Uint8Array(0), sizeBytes: 0 }],
      nonDeletedCount: 0,
      totalBytes: 0,
    };

    for (const snap of [emptySnap, delOnlySnap]) {
      const res = applyKbSnapshotToDir({ targetDir: kbDir, snapshot: snap, approvedRemovals: [], allowedRoot: cwd, restrictToRoot: true });
      assert.equal(res.published, false);
      assert.equal(res.reason, "remote snapshot has no files; local copy left unchanged");
      assert.equal(fs.readFileSync(path.join(kbDir, "keep-old.md"), "utf8"), "old-content");
      assert.equal(JSON.parse(fs.readFileSync(path.join(kbDir, ".kb-state"), "utf8")).version, "v0");
    }

    // cosmos_sync_kb rejects /, $HOME, cwd itself, outside cwd, dot-dir, and non-empty dir without .kb-state.
    const unmanaged = path.join(cwd, "unmanaged");
    fs.mkdirSync(unmanaged);
    fs.writeFileSync(path.join(unmanaged, "file.txt"), "hi", "utf8");

    assert.throws(() => validateKbTargetDir("/", { allowedRoot: cwd, restrictToRoot: true }), /root or home/i);
    assert.throws(() => validateKbTargetDir(os.homedir(), { allowedRoot: cwd, restrictToRoot: true }), /root or home/i);
    assert.throws(() => validateKbTargetDir(cwd, { allowedRoot: cwd, restrictToRoot: true }), /strictly inside/i);
    assert.throws(() => validateKbTargetDir(path.join(root, "outside"), { allowedRoot: cwd, restrictToRoot: true }), /strictly inside/i);
    assert.throws(() => validateKbTargetDir(path.join(cwd, ".hidden-kb"), { allowedRoot: cwd, restrictToRoot: true }), /dot-directory/i);
    assert.throws(() => validateKbTargetDir(unmanaged, { allowedRoot: cwd, restrictToRoot: true }), /\.kb-state/i);

    const mixedSnap = {
      version: "v3",
      files: [
        { path: "keep-old.md", deleted: false, content: Buffer.from("new-content"), sizeBytes: 11 },
        { path: "remove-me.md", deleted: true, content: new Uint8Array(0), sizeBytes: 0 },
      ],
      nonDeletedCount: 1,
      totalBytes: 11,
    };
    // Symlinks are included in listLocalKbRemovals.
    assert.deepEqual(listLocalKbRemovals(kbDir, mixedSnap), ["extra-link", "remove-me.md"]);

    const prompts = [];
    const mock = makeMockPi();
    let currentSnap = mixedSnap;
    registerCosmosTools(mock.pi, {
      loadSettings: () => ({ settings: makeSettings({ enableInfraNetworkTools: true }) }),
      clientFactory: async () => ({
        fetchKbSyncSnapshot: async () => currentSnap,
      }),
    });

    const syncTool = mock.state.tools.get("cosmos_sync_kb");
    const ctx = makeTuiCtx({
      cwd: cwdLink,
      ui: {
        approve: async (p) => {
          prompts.push(p.full);
          return "once";
        },
      },
    });

    // Empty remote snapshot fails BEFORE approval and leaves local copy untouched.
    currentSnap = emptySnap;
    const emptyRes = await syncTool.execute("kb-empty", { targetDir: "kb" }, undefined, undefined, ctx);
    assert.equal(emptyRes.isError, true);
    assert.match(emptyRes.content[0].text, /remote snapshot has no files; local copy left unchanged/);
    assert.equal(prompts.length, 0);

    // Mixed snapshot via symlinked cwd shows exact removal count (file + symlink) and publishes atomically.
    currentSnap = mixedSnap;
    const syncRes = await syncTool.execute("kb-ok", { targetDir: "kb" }, undefined, undefined, ctx);
    assert.equal(syncRes.isError, undefined, syncRes.content[0]?.text);
    assert.match(prompts[0], /Local Files To Be Removed: 2/);
    assert.equal(fs.readFileSync(path.join(kbDir, "keep-old.md"), "utf8"), "new-content");
    assert.equal(fs.existsSync(path.join(kbDir, "remove-me.md")), false);
    assert.equal(fs.existsSync(path.join(kbDir, "extra-link")), false);
    assert.equal(JSON.parse(fs.readFileSync(path.join(kbDir, ".kb-state"), "utf8")).version, "v3");

    // File added during approval aborts and leaves target untouched.
    const addDuringCtx = makeTuiCtx({
      cwd,
      ui: {
        approve: async () => {
          fs.writeFileSync(path.join(kbDir, "sneaky-added.md"), "keep-me", "utf8");
          return "once";
        },
      },
    });
    const addedRes = await syncTool.execute("kb-added", { targetDir: "kb" }, undefined, undefined, addDuringCtx);
    assert.equal(addedRes.isError, true);
    assert.match(addedRes.content[0].text, /unapproved local file removal/i);
    assert.equal(fs.readFileSync(path.join(kbDir, "sneaky-added.md"), "utf8"), "keep-me");
    fs.unlinkSync(path.join(kbDir, "sneaky-added.md"));

    // Parent directory swapped (rename + symlink to decoy) during approval aborts with targetDir-changed conflict.
    const swapCwd = path.join(root, "swap-cwd");
    const swapParent = path.join(swapCwd, "parent");
    const swapParentMoved = path.join(swapCwd, "parent-moved");
    const swapSub = path.join(swapParent, "kb");
    const decoyParent = path.join(swapCwd, "decoy-parent");
    const decoySub = path.join(decoyParent, "kb");
    fs.mkdirSync(swapSub, { recursive: true });
    fs.mkdirSync(decoySub, { recursive: true });
    fs.writeFileSync(path.join(swapSub, ".kb-state"), JSON.stringify({ version: "v0" }), "utf8");
    fs.writeFileSync(path.join(decoySub, ".kb-state"), JSON.stringify({ version: "decoy" }), "utf8");
    let swapApproved = false;
    const swapCtx = makeTuiCtx({
      cwd: swapCwd,
      ui: {
        approve: async () => {
          swapApproved = true;
          fs.renameSync(swapParent, swapParentMoved);
          fs.symlinkSync(decoyParent, swapParent);
          return "once";
        },
      },
    });
    const swapRes = await syncTool.execute("kb-swap", { targetDir: "parent/kb" }, undefined, undefined, swapCtx);
    assert.equal(swapApproved, true, "parent swap test must reach approval before swapping");
    assert.equal(swapRes.isError, true);
    assert.match(swapRes.content[0].text, /changed since approval/i);
    assert.equal(JSON.parse(fs.readFileSync(path.join(decoySub, ".kb-state"), "utf8")).version, "decoy");
    assert.equal(JSON.parse(fs.readFileSync(path.join(swapParentMoved, "kb", ".kb-state"), "utf8")).version, "v0");

    // Swap failure (staging -> target rename throws) must roll backup dir and .kb-state back intact.
    const realRenameSync = fs.renameSync;
    const kbReal = fs.realpathSync(kbDir);
    let injected = false;
    fs.renameSync = (oldPath, newPath) => {
      if (
        !injected &&
        path.basename(String(oldPath)).startsWith(".kb-stage-") &&
        String(newPath) === kbReal
      ) {
        injected = true;
        throw new Error("simulated-swap-failure");
      }
      return realRenameSync(oldPath, newPath);
    };
    syncBuiltinESMExports();
    try {
      const rollbackSnap = {
        version: "v4-failed",
        files: [{ path: "should-not-land.md", deleted: false, content: Buffer.from("bad"), sizeBytes: 3 }],
        nonDeletedCount: 1,
        totalBytes: 3,
      };
      assert.throws(
        () => applyKbSnapshotToDir({
          targetDir: kbDir,
          snapshot: rollbackSnap,
          approvedRemovals: listLocalKbRemovals(kbDir, rollbackSnap),
          allowedRoot: cwd,
          restrictToRoot: true,
        }),
        /simulated-swap-failure/,
      );
      assert.equal(injected, true);
    } finally {
      fs.renameSync = realRenameSync;
      syncBuiltinESMExports();
    }
    assert.equal(fs.readFileSync(path.join(kbDir, "keep-old.md"), "utf8"), "new-content");
    assert.equal(fs.existsSync(path.join(kbDir, "should-not-land.md")), false);
    assert.equal(JSON.parse(fs.readFileSync(path.join(kbDir, ".kb-state"), "utf8")).version, "v3");

    // Failed rollback names backupDir and preserves swap error as cause.
    let swapStageFailed = false;
    let recordedBackupDir = "";
    fs.renameSync = (oldPath, newPath) => {
      const oldBase = path.basename(String(oldPath));
      if (!swapStageFailed && oldBase.startsWith(".kb-stage-") && String(newPath) === kbReal) {
        swapStageFailed = true;
        throw new Error("primary-swap-boom");
      }
      if (oldBase.startsWith(".kb-backup-") && String(newPath) === kbReal) {
        recordedBackupDir = String(oldPath);
        throw new Error("rollback-boom");
      }
      return realRenameSync(oldPath, newPath);
    };
    syncBuiltinESMExports();
    try {
      const failSnap = {
        version: "v5-double-fail",
        files: [{ path: "keep-old.md", deleted: false, content: Buffer.from("bad"), sizeBytes: 3 }],
        nonDeletedCount: 1,
        totalBytes: 3,
      };
      assert.throws(
        () => applyKbSnapshotToDir({
          targetDir: kbDir,
          snapshot: failSnap,
          approvedRemovals: listLocalKbRemovals(kbDir, failSnap),
          allowedRoot: cwd,
          restrictToRoot: true,
        }),
        (err) =>
          recordedBackupDir.length > 0 &&
          err.message.includes(recordedBackupDir) &&
          err.cause instanceof Error &&
          err.cause.message === "primary-swap-boom",
      );
    } finally {
      fs.renameSync = realRenameSync;
      syncBuiltinESMExports();
      // Restore targetDir from backupDir so temp dir cleanup stays clean.
      if (recordedBackupDir && fs.existsSync(recordedBackupDir) && !fs.existsSync(kbReal)) {
        realRenameSync(recordedBackupDir, kbReal);
      }
    }
  });
});

// ---------- LLM Local File Upload & TOCTOU ----------

test("llm local file upload: cwd required, escape/symlink rejected, case-insensitive denylist, single-buffer TOCTOU", async () => {
  const deniedPaths = [
    ".ENV",
    ".envrc",
    ".env-prod",
    ".ENV_local",
    "sub/my.Env",
    ".Augment/x",
    ".netrc",
    ".npmrc",
    ".kube/config",
    ".config/gh/hosts.yml",
    "id_ecdsa.pub",
    "nested/.git/HEAD",
    `secret.${"P" + "E" + "M"}`,
  ];
  for (const p of deniedPaths) {
    assert.ok(isDeniedLlmUploadPath(p), `Expected denylist match for ${p}`);
  }

  await withAsyncTempDir("omp-llm-upload-", async (root) => {
    const cwd = path.join(root, "proj");
    const outsideDir = path.join(root, "outside-dir");
    const outsideFile = path.join(outsideDir, "outside.txt");
    fs.mkdirSync(cwd, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(outsideFile, "outside", "utf8");
    const safeFile = path.join(cwd, "notes.txt");
    const original = Buffer.from("approved-original-bytes-v1", "utf8");
    const originalSha = createHash("sha256").update(original).digest("hex");
    fs.writeFileSync(safeFile, original);
    const linkPath = path.join(cwd, "link.txt");
    fs.symlinkSync(outsideFile, linkPath);
    const hardLinkPath = path.join(cwd, "hardlink.txt");
    fs.linkSync(safeFile, hardLinkPath);

    await assert.rejects(() => readLocalFileForLlmUpload("notes.txt", undefined), /cwd.*unavailable/i);
    await assert.rejects(() => readLocalFileForLlmUpload("../outside-dir/outside.txt", cwd), /escapes/i);
    await assert.rejects(() => readLocalFileForLlmUpload("link.txt", cwd), /ELOOP|symlink/i);
    await assert.rejects(() => readLocalFileForLlmUpload("hardlink.txt", cwd), /hard-linked/i);
    await assert.rejects(() => readLocalFileForLlmUpload(".envrc", cwd), /denied/i);
    await assert.rejects(() => readLocalFileForLlmUpload(".env-prod", cwd), /denied/i);
    await assert.rejects(() => readLocalFileForLlmUpload(".ENV_local", cwd), /denied/i);

    // Deterministic parent-directory race: swap parent dir to symlink pointing outside cwd during open().
    const raceParent = path.join(cwd, "sub");
    fs.mkdirSync(raceParent, { recursive: true });
    const raceFile = path.join(raceParent, "race.txt");
    fs.writeFileSync(raceFile, "inside", "utf8");
    const realOpen = fsPromises.open;
    let swapped = false;
    fsPromises.open = async (p, ...rest) => {
      if (!swapped && String(p) === raceFile) {
        swapped = true;
        fs.rmSync(raceParent, { recursive: true, force: true });
        fs.symlinkSync(outsideDir, raceParent);
        return realOpen(path.join(raceParent, "outside.txt"), ...rest);
      }
      return realOpen(p, ...rest);
    };
    syncBuiltinESMExports();
    try {
      await assert.rejects(
        () => readLocalFileForLlmUpload("sub/race.txt", cwd),
        /escapes the working directory/i,
      );
      assert.equal(swapped, true);
    } finally {
      fsPromises.open = realOpen;
      syncBuiltinESMExports();
    }

    // Remove hard link so safeFile has nlink === 1 for the valid upload checks.
    fs.unlinkSync(hardLinkPath);

    let uploadedBytes = null;
    let promptText = "";
    let approveCalls = 0;
    const mock = makeMockPi();
    registerCosmosTools(mock.pi, {
      loadSettings: () => ({ settings: makeSettings({ enableLocalFileUploadTool: true }) }),
      clientFactory: async () => ({
        uploadVfsFile: async (p) => {
          uploadedBytes = Buffer.from(p.bytes);
          return { fileId: "fid-1", seq: 1, size: p.bytes.byteLength, sha256Hex: createHash("sha256").update(p.bytes).digest("hex") };
        },
        createArtifactUpload: async (p) => {
          throw new Error(`stop-after-init:${p.sha256Hex}:${p.sizeBytes}`);
        },
        finalizeHostedArtifact: async () => {
          throw new Error("unreachable");
        },
      }),
    });

    const uploadTool = mock.state.tools.get("cosmos_upload_local_file");
    const ctx = makeTuiCtx({
      cwd,
      ui: {
        approve: async (p) => {
          approveCalls += 1;
          promptText = p.full;
          // Mutate and unlink file AFTER preflight read and BEFORE commit!
          fs.writeFileSync(safeFile, "tampered-after-approval", "utf8");
          fs.unlinkSync(safeFile);
          return "once";
        },
      },
    });

    // Empty hosted file (0 bytes) and 11 MiB VFS file rejected BEFORE approval.
    const emptyFile = path.join(cwd, "empty.txt");
    fs.writeFileSync(emptyFile, Buffer.alloc(0));
    const emptyHa = await uploadTool.execute(
      "up-empty-ha",
      { filePath: "empty.txt", target: "hosted_artifact" },
      undefined,
      undefined,
      ctx,
    );
    assert.equal(emptyHa.isError, true);
    assert.match(emptyHa.content[0].text, /empty file/i);
    assert.equal(approveCalls, 0);

    const elevenMib = path.join(cwd, "huge.bin");
    fs.writeFileSync(elevenMib, Buffer.alloc(11 * 1024 * 1024, 0x42));
    const hugeVfs = await uploadTool.execute(
      "up-huge-vfs",
      { filePath: "huge.bin", target: "vfs", filesystemId: "user", vfsPath: "docs/huge.bin" },
      undefined,
      undefined,
      ctx,
    );
    assert.equal(hugeVfs.isError, true);
    assert.match(hugeVfs.content[0].text, new RegExp(String(MAX_VFS_BINARY_READ_BYTES)));
    assert.equal(approveCalls, 0);

    const vfsRes = await uploadTool.execute(
      "up-vfs",
      { filePath: "notes.txt", target: "vfs", filesystemId: "user", vfsPath: "docs/notes.txt" },
      undefined,
      undefined,
      ctx,
    );
    assert.equal(vfsRes.isError, undefined);
    assert.match(promptText, new RegExp(originalSha));
    assert.deepEqual(uploadedBytes, original, "commit must upload the exact pre-approval buffer without re-reading");

    // Re-create file and check hosted_artifact disclosure + single-buffer SHA passed to createArtifactUpload.
    fs.writeFileSync(safeFile, original);
    const haRes = await uploadTool.execute(
      "up-ha",
      { filePath: "notes.txt", target: "hosted_artifact", agentId: SYNTHETIC_IDS.agent },
      undefined,
      undefined,
      ctx,
    );
    assert.equal(haRes.isError, true);
    assert.match(promptText, /Anyone with the link may be able to open these files\. Tenant-only links are not supported\./);
    assert.match(haRes.content[0].text, new RegExp(`stop-after-init:${originalSha}:${original.byteLength}`));
  });
});

// ---------- Approval Prompt Exactness (item 45) ----------

test("approval prompts: long/whitespace paths stay distinct, commit_text shows SHA-256 + preview, comment shows anchor + body length", async () => {
  const prompts = [];
  const mock = makeMockPi();
  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: makeSettings() }),
    clientFactory: async () => ({
      uploadVfsFile: async (p) => ({ fileId: "fid-1", seq: 1, size: p.bytes.byteLength, sha256Hex: createHash("sha256").update(p.bytes).digest("hex") }),
      appendVfsComment: async (p) => ({ event: { kind: p.event.kind, eventId: "e1", commentId: "c1" } }),
    }),
  });
  const ctx = makeTuiCtx({
    ui: {
      approve: async (prompt) => {
        prompts.push(prompt);
        return "denied";
      },
    },
  });
  const vfsWrite = mock.state.tools.get("cosmos_vfs_write");

  // Two long (>600 char) paths differing only at the end.
  const longBase = `dir/${"a".repeat(650)}`;
  await vfsWrite.execute("lp-1", { action: "commit_text", filesystemId: "user", path: `${longBase}-one.md`, content: "hello preview" }, undefined, undefined, ctx);
  await vfsWrite.execute("lp-2", { action: "commit_text", filesystemId: "user", path: `${longBase}-two.md`, content: "hello preview" }, undefined, undefined, ctx);
  assert.notEqual(prompts[0].full, prompts[1].full);
  assert.notEqual(prompts[0].compact, prompts[1].compact);
  const expectedSha = createHash("sha256").update("hello preview", "utf8").digest("hex");
  assert.match(prompts[0].full, new RegExp(expectedSha));
  assert.match(prompts[0].full, /Content \(13 chars, 13 bytes\):\n│ hello preview/);

  // Two paths differing only in whitespace.
  await vfsWrite.execute("ws-1", { action: "commit_text", filesystemId: "user", path: "docs/a  b.md", content: "x" }, undefined, undefined, ctx);
  await vfsWrite.execute("ws-2", { action: "commit_text", filesystemId: "user", path: "docs/a b.md", content: "x" }, undefined, undefined, ctx);
  assert.notEqual(prompts[2].full, prompts[3].full);
  assert.notEqual(prompts[2].compact, prompts[3].compact);

  // Comment prompt includes exact JSON-quoted anchor and full payload body.
  await vfsWrite.execute(
    "cm-p",
    { action: "append_comment", filesystemId: "user", path: "docs/a.md", kind: 5, commentId: "c1", anchorJson: '{"line":42}', body: "reanchor note" },
    undefined,
    undefined,
    ctx,
  );
  assert.match(prompts[4].full, /Anchor: "\{\\"line\\":42\}"/);
  assert.match(prompts[4].full, /Body \(13 chars, 13 bytes\):\n│ reanchor note/);

  // Two anchors differing only in whitespace produce distinct full and compact prompts.
  await vfsWrite.execute(
    "cm-ws-1",
    { action: "append_comment", filesystemId: "user", path: "docs/a.md", kind: 5, commentId: "c1", anchorJson: '{"text":"a  b"}', body: "note" },
    undefined,
    undefined,
    ctx,
  );
  await vfsWrite.execute(
    "cm-ws-2",
    { action: "append_comment", filesystemId: "user", path: "docs/a.md", kind: 5, commentId: "c1", anchorJson: '{"text":"a b"}', body: "note" },
    undefined,
    undefined,
    ctx,
  );
  assert.notEqual(prompts[5].full, prompts[6].full);
  assert.notEqual(prompts[5].compact, prompts[6].compact);

  // Two anchors differing only after character 500 produce distinct full and compact prompts.
  const longAnchorPad = "z".repeat(520);
  await vfsWrite.execute(
    "cm-len-1",
    { action: "append_comment", filesystemId: "user", path: "docs/a.md", kind: 5, commentId: "c1", anchorJson: JSON.stringify({ pad: longAnchorPad, tail: "one" }), body: "note" },
    undefined,
    undefined,
    ctx,
  );
  await vfsWrite.execute(
    "cm-len-2",
    { action: "append_comment", filesystemId: "user", path: "docs/a.md", kind: 5, commentId: "c1", anchorJson: JSON.stringify({ pad: longAnchorPad, tail: "two" }), body: "note" },
    undefined,
    undefined,
    ctx,
  );
  assert.notEqual(prompts[7].full, prompts[8].full);
  assert.notEqual(prompts[7].compact, prompts[8].compact);
});

// ---------- B-1: Leak-Free Malformed Response Errors ----------

test("B-1: malformed remote responses omit synthetic canaries from registered tool content and details", async () => {
  const validSha256B64 = createHash("sha256").update("hello", "utf8").digest("base64");
  const cases = [
    {
      name: "append_comment invalid kind",
      tool: "cosmos_vfs_write",
      params: { action: "append_comment", filesystemId: "user", path: "docs/a.md", kind: 1, body: "hi" },
      canaries: ["CANARY_KIND_L1", "CANARY_KIND_L2"],
      responseBody: { event: { kind: "CANARY_KIND_L1\nCANARY_KIND_L2" } },
    },
    {
      name: "upload_file invalid seq",
      tool: "cosmos_vfs_write",
      params: { action: "commit_text", filesystemId: "user", path: "docs/a.md", content: "hello" },
      canaries: ["CANARY_SEQ_VAL"],
      responseBody: { file_id: "fid-1", seq: "CANARY_SEQ_VAL", size: 5, sha256: validSha256B64 },
    },
    {
      name: "upload_file invalid size",
      tool: "cosmos_vfs_write",
      params: { action: "commit_text", filesystemId: "user", path: "docs/a.md", content: "hello" },
      canaries: ["CANARY_SIZE_VAL"],
      responseBody: { file_id: "fid-1", seq: 1, size: "CANARY_SIZE_VAL", sha256: validSha256B64 },
    },
    {
      name: "fetch_content invalid base64 path",
      tool: "cosmos_vfs_read",
      params: { action: "read", filesystemId: "user", path: "docs/a.md" },
      canaries: ["CANARY_PATH_L1", "CANARY_PATH_L2"],
      responseBody: { files: [{ path: "CANARY_PATH_L1\nCANARY_PATH_L2", content: "!!!bad-base64!!!" }] },
    },
    {
      name: "kb_sync duplicate path",
      tool: "cosmos_kb_inspect",
      params: { action: "preview_sync" },
      canaries: ["CANARY_KB_DUP_PATH"],
      responseBody: {
        version: "v1",
        files: [
          { path: "dup/CANARY_KB_DUP_PATH.md", deleted: false, content: "aGVsbG8=" },
          { path: "dup/CANARY_KB_DUP_PATH.md", deleted: false, content: "aGVsbG8=" },
        ],
      },
    },
  ];

  for (const tc of cases) {
    const mock = makeMockPi();
    registerCosmosTools(mock.pi, {
      loadSettings: () => ({ settings: makeSettings() }),
      clientFactory: async () => new CosmosClient({
        credentials: SYNTHETIC_CREDS,
        fetchImpl: async () => new Response(JSON.stringify(tc.responseBody), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      }),
    });
    const ctx = makeTuiCtx({ ui: { approve: async () => "once" } });
    const tool = mock.state.tools.get(tc.tool);
    const res = await tool.execute(`b1-${tc.name}`, tc.params, undefined, undefined, ctx);
    assert.equal(res.isError, true, `${tc.name} must return isError: true`);
    const contentText = JSON.stringify(res.content);
    const detailsText = JSON.stringify(res.details ?? null);
    for (const canary of tc.canaries) {
      assert.equal(contentText.includes(canary), false, `${tc.name} leaked ${canary} in content`);
      assert.equal(detailsText.includes(canary), false, `${tc.name} leaked ${canary} in details`);
    }
  }
});

// ---------- TUI Flows (table-driven, item 47) ----------

test("tui flows: /cosmos routing for 5 new commands, non-TUI refusal, epoch drift, VFS delete, pagination, deleted hides Delete, kb sync ctx.cwd", async () => {
  // Command routing for all 5 new commands.
  const routes = [
    ["tags", { kind: "tags" }],
    ["tags agent-1", { kind: "tags", agentId: "agent-1" }],
    ["mcp-request agent-1 cfg-2", { kind: "mcp-request", agentId: "agent-1", mcpConfigId: "cfg-2" }],
    ["refresh-git", { kind: "refresh-git" }],
    ["refresh-git agent-2", { kind: "refresh-git", agentId: "agent-2" }],
    ["vfs user", { kind: "vfs", args: "user" }],
    ["kb sync", { kind: "kb", args: "sync" }],
  ];
  for (const [input, expected] of routes) {
    assert.deepEqual(parseCosmosCommandArgs(input), expected, `routing mismatch for /cosmos ${input}`);
  }

  const makeFlows = (client, opts = {}) => {
    let epoch = opts.epoch ?? 1;
    let ownerCtx = opts.ownerCtx;
    const runtime = {
      getAttachment: () => null,
      onAttachment: () => {},
      getLifecycleSignal: () => new AbortController().signal,
      abortAndRotateLifecycle: () => {},
      getOwnerContext: () => ownerCtx,
      getSessionEpoch: () => epoch,
    };
    const flows = createVfsKbFlows({
      runtime,
      loadSettings: () => makeSettings(),
      getClient: async () => client,
    });
    return {
      flows,
      setOwner: (c) => { ownerCtx = c; },
      bumpEpoch: () => { epoch += 1; },
    };
  };

  // Non-TUI refusal on /cosmos kb sync.
  let kbFetches = 0;
  const rpcNotes = [];
  const rpcHarness = makeFlows({
    fetchKbSyncSnapshot: async () => {
      kbFetches += 1;
      return { version: "v1", files: [], nonDeletedCount: 0, totalBytes: 0 };
    },
  });
  const rpcCtx = makeRpcCtx({ ui: { notify: (m) => rpcNotes.push(m) } });
  rpcHarness.setOwner(rpcCtx);
  await rpcHarness.flows.browseKb(rpcCtx, undefined, "sync");
  assert.equal(kbFetches, 0);
  assert.ok(rpcNotes.some((m) => /interactive TUI main session/i.test(m)));

  // Epoch change during approval sends zero commitVfsChanges requests.
  let commitCalls = 0;
  const epochNotes = [];
  const epochHarness = makeFlows({
    fetchVfsChanges: async () => ({
      latestSeq: 5,
      changes: [{ path: "docs/del.md", seq: 5, size: 10, deleted: false }],
    }),
    commitVfsChanges: async () => {
      commitCalls += 1;
      return { newSeq: 6 };
    },
  });
  const epochQueue = ["Delete file by path"];
  const epochCtx = makeTuiCtx({
    ui: {
      select: async () => epochQueue.shift(),
      input: async () => "docs/del.md",
      approve: async () => {
        epochHarness.bumpEpoch();
        return "once";
      },
      notify: (m) => epochNotes.push(m),
    },
  });
  epochHarness.setOwner(epochCtx);
  await epochHarness.flows.browseVfs(epochCtx, undefined, "user");
  assert.equal(commitCalls, 0);
  assert.ok(epochNotes.some((m) => /session changed/i.test(m)));

  // One successful TUI VFS delete.
  const delCommits = [];
  const delHarness = makeFlows({
    fetchVfsChanges: async () => ({
      latestSeq: 9,
      changes: [{ path: "docs/del.md", seq: 9, size: 4, deleted: false }],
    }),
    commitVfsChanges: async (p) => {
      delCommits.push(p);
      return { newSeq: 10 };
    },
  });
  const delQueue = ["Delete file by path"];
  const delCtx = makeTuiCtx({
    ui: {
      select: async () => delQueue.shift(),
      input: async () => "docs/del.md",
      approve: async () => "once",
    },
  });
  delHarness.setOwner(delCtx);
  await delHarness.flows.browseVfs(delCtx, undefined, "user");
  assert.equal(delCommits.length, 1);
  assert.deepEqual(delCommits[0].fileChanges, [{ path: "docs/del.md", deleted: true, baseSeq: 9 }]);

  // Pagination collects page 2 and stops on repeated token with truncation notice.
  const seenItems = [];
  const pageNotes = [];
  const pageTokens = [];
  const pageHarness = makeFlows({
    listVfsVersionedFiles: async (p) => {
      pageTokens.push(p.pageToken ?? "<first>");
      if (!p.pageToken) {
        return {
          files: [{ path: "p1.md", versionCount: 1, latestTimestamp: "t1", deleted: false }],
          nextPageToken: "tok-2",
        };
      }
      return {
        files: [{ path: "p2.md", versionCount: 1, latestTimestamp: "t2", deleted: true }],
        nextPageToken: "tok-2",
      };
    },
  });
  const pageQueue = ["Browse versioned files"];
  const pageCtx = makeTuiCtx({
    ui: {
      select: async (_title, items) => {
        if (pageQueue.length > 0) return pageQueue.shift();
        seenItems.push(...items);
        return undefined;
      },
      notify: (m) => pageNotes.push(m),
    },
  });
  pageHarness.setOwner(pageCtx);
  await pageHarness.flows.browseVfs(pageCtx, undefined, "user");
  assert.deepEqual(pageTokens, ["<first>", "tok-2"]);
  assert.ok(seenItems.some((i) => i.label.includes("p1.md")));
  assert.ok(seenItems.some((i) => i.label.includes("p2.md [deleted]")));
  assert.ok(pageNotes.some((m) => /truncated.*2 versioned files/i.test(m)));
  assert.equal(pageNotes.some((m) => m.includes("20")), false, "truncation notice must not mention 20");

  // Deleted files hide the Delete action.
  const actionLabels = [];
  const hiddenQueue = ["Browse files", "gone.md [deleted]"];
  const hiddenHarness = makeFlows({
    fetchVfsChanges: async () => ({
      latestSeq: 3,
      changes: [{ path: "gone.md", seq: 3, size: 1, deleted: true }],
    }),
  });
  const hiddenCtx = makeTuiCtx({
    ui: {
      select: async (_title, items) => {
        if (hiddenQueue.length > 0) return hiddenQueue.shift();
        actionLabels.push(...items.map((i) => i.label));
        return undefined;
      },
    },
  });
  hiddenHarness.setOwner(hiddenCtx);
  await hiddenHarness.flows.browseVfs(hiddenCtx, undefined, "user");
  assert.ok(actionLabels.length > 0);
  assert.equal(actionLabels.some((l) => /delete/i.test(l)), false, "deleted file must hide Delete action");

  // /cosmos command handler: all 5 new commands through createCosmosCommandHandler.
  const makeCommandHarness = (client, initialCtx) => {
    let ownerCtx = initialCtx;
    const mock = makeMockPi();
    const runtime = {
      getAttachment: () => null,
      onAttachment: () => {},
      getLifecycleSignal: () => new AbortController().signal,
      abortAndRotateLifecycle: () => {},
      getOwnerContext: () => ownerCtx,
      getSessionEpoch: () => 1,
      loadSettings: () => ({ settings: makeSettings() }),
      clientFactory: async () => client,
    };
    const handler = createCosmosCommandHandler(mock.pi, runtime);
    return { handler, setOwner: (c) => { ownerCtx = c; } };
  };

  // tags: approval (with >160 char + double-space value), denial, and non-TUI refusal.
  const exactTagValue = `a  b-${"v".repeat(180)}`;
  const tagCalls = [];
  const tagPrompts = [];
  const tagClient = {
    getAgent: async () => ({ agentId: SYNTHETIC_IDS.agent, tags: [] }),
    updateSessionTag: async (p) => {
      tagCalls.push(p);
      return { ok: true };
    },
  };
  const tagTuiCtx = makeTuiCtx({
    ui: {
      select: async () => "Set tag (key=value)",
      input: async () => `env=${exactTagValue}`,
      approve: async (prompt) => {
        tagPrompts.push(prompt);
        return "once";
      },
    },
  });
  const tagHarness = makeCommandHarness(tagClient, tagTuiCtx);
  await tagHarness.handler(`tags ${SYNTHETIC_IDS.agent}`, tagTuiCtx);
  assert.equal(tagCalls.length, 1);
  assert.equal(tagCalls[0].agentId, SYNTHETIC_IDS.agent);
  assert.equal(tagCalls[0].key, "env");
  assert.equal(tagCalls[0].value, exactTagValue);
  assert.equal(tagCalls[0].delete, false);
  assert.ok(tagPrompts[0].full.includes(JSON.stringify(exactTagValue)), "full tag prompt must contain exact value");
  assert.ok(tagPrompts[0].compact.includes(JSON.stringify(exactTagValue)), "compact tag prompt must contain exact value");

  tagCalls.length = 0;
  let tagDenyApproves = 0;
  const tagDenyCtx = makeTuiCtx({
    ui: {
      select: async () => "Set tag (key=value)",
      input: async () => "env=denied",
      approve: async () => {
        tagDenyApproves += 1;
        return "denied";
      },
    },
  });
  tagHarness.setOwner(tagDenyCtx);
  await tagHarness.handler(`tags ${SYNTHETIC_IDS.agent}`, tagDenyCtx);
  assert.equal(tagDenyApproves, 1);
  assert.equal(tagCalls.length, 0);

  const tagRpcCtx = makeRpcCtx();
  tagHarness.setOwner(tagRpcCtx);
  await tagHarness.handler(`tags ${SYNTHETIC_IDS.agent}`, tagRpcCtx);
  assert.equal(tagCalls.length, 0);

  // mcp-request: approval, denial, and non-TUI refusal.
  const mcpCalls = [];
  const mcpClient = {
    requestSessionMcpServer: async (p) => {
      mcpCalls.push(p);
      return { status: "queued" };
    },
  };
  const mcpApproveCtx = makeTuiCtx({ ui: { approve: async () => "once" } });
  const mcpHarness = makeCommandHarness(mcpClient, mcpApproveCtx);
  await mcpHarness.handler(`mcp-request ${SYNTHETIC_IDS.agent} cfg-synth-9`, mcpApproveCtx);
  assert.equal(mcpCalls.length, 1);
  assert.equal(mcpCalls[0].agentId, SYNTHETIC_IDS.agent);
  assert.equal(mcpCalls[0].mcpConfigId, "cfg-synth-9");

  mcpCalls.length = 0;
  let mcpDenyApproves = 0;
  const mcpDenyCtx = makeTuiCtx({
    ui: {
      approve: async () => {
        mcpDenyApproves += 1;
        return "denied";
      },
    },
  });
  mcpHarness.setOwner(mcpDenyCtx);
  await mcpHarness.handler(`mcp-request ${SYNTHETIC_IDS.agent} cfg-synth-9`, mcpDenyCtx);
  assert.equal(mcpDenyApproves, 1);
  assert.equal(mcpCalls.length, 0);

  const mcpRpcCtx = makeRpcCtx();
  mcpHarness.setOwner(mcpRpcCtx);
  await mcpHarness.handler(`mcp-request ${SYNTHETIC_IDS.agent} cfg-synth-9`, mcpRpcCtx);
  assert.equal(mcpCalls.length, 0);

  // refresh-git: approval, denial, and non-TUI refusal.
  const gitCalls = [];
  const gitClient = {
    refreshGitCredentials: async (p) => {
      gitCalls.push(p);
      return { ok: true, requestId: "req-1" };
    },
  };
  const gitApproveCtx = makeTuiCtx({
    ui: {
      input: async () => "example-org",
      select: async () => "Skip cache (force refresh)",
      approve: async () => "once",
    },
  });
  const gitHarness = makeCommandHarness(gitClient, gitApproveCtx);
  await gitHarness.handler(`refresh-git ${SYNTHETIC_IDS.agent}`, gitApproveCtx);
  assert.equal(gitCalls.length, 1);
  assert.equal(gitCalls[0].agentId, SYNTHETIC_IDS.agent);
  assert.equal(gitCalls[0].owner, "example-org");
  assert.equal(gitCalls[0].skipCache, true);

  gitCalls.length = 0;
  let gitDenyApproves = 0;
  const gitDenyCtx = makeTuiCtx({
    ui: {
      input: async () => "example-org",
      select: async () => "Use cache (default)",
      approve: async () => {
        gitDenyApproves += 1;
        return "denied";
      },
    },
  });
  gitHarness.setOwner(gitDenyCtx);
  await gitHarness.handler(`refresh-git ${SYNTHETIC_IDS.agent}`, gitDenyCtx);
  assert.equal(gitDenyApproves, 1);
  assert.equal(gitCalls.length, 0);

  const gitRpcCtx = makeRpcCtx();
  gitHarness.setOwner(gitRpcCtx);
  await gitHarness.handler(`refresh-git ${SYNTHETIC_IDS.agent}`, gitRpcCtx);
  assert.equal(gitCalls.length, 0);

  // vfs: /cosmos vfs user calls fetchVfsChanges with scope.
  const vfsCalls = [];
  const vfsClient = {
    fetchVfsChanges: async (p) => {
      vfsCalls.push(p);
      return { latestSeq: 1, changes: [] };
    },
  };
  const vfsCtx = makeTuiCtx({ ui: { select: async () => "Browse files" } });
  const vfsHarness = makeCommandHarness(vfsClient, vfsCtx);
  await vfsHarness.handler("vfs user", vfsCtx);
  assert.equal(vfsCalls.length, 1);
  assert.equal(vfsCalls[0].filesystemId, "user");
  assert.equal(vfsCalls[0].spaceId, "");

  // kb: /cosmos kb manifest calls getKbManifest.
  let kbManifestCalls = 0;
  const kbCmdClient = {
    getKbManifest: async () => {
      kbManifestCalls += 1;
      return { version: "v9", sha256: "deadbeef" };
    },
  };
  const kbCmdCtx = makeTuiCtx({ ui: { select: async () => undefined } });
  const kbCmdHarness = makeCommandHarness(kbCmdClient, kbCmdCtx);
  await kbCmdHarness.handler("kb manifest", kbCmdCtx);
  assert.equal(kbManifestCalls, 1);

  // /cosmos kb sync resolves relative target against ctx.cwd (not process.cwd()).
  await withAsyncTempDir("omp-kb-tui-cwd-", async (root) => {
    const kbCwd = path.join(root, "custom-cwd");
    const targetKb = path.join(kbCwd, "local-kb");
    fs.mkdirSync(targetKb, { recursive: true });
    fs.writeFileSync(path.join(targetKb, ".kb-state"), JSON.stringify({ version: "v0" }), "utf8");
    const kbHarness = makeFlows({
      fetchKbSyncSnapshot: async () => ({
        version: "v1",
        files: [{ path: "synced.md", deleted: false, content: Buffer.from("from-tui"), sizeBytes: 8 }],
        nonDeletedCount: 1,
        totalBytes: 8,
      }),
    });
    const kbCtx = makeTuiCtx({
      cwd: kbCwd,
      ui: {
        input: async () => "local-kb",
        approve: async () => "once",
      },
    });
    kbHarness.setOwner(kbCtx);
    await kbHarness.flows.browseKb(kbCtx, undefined, "sync");
    assert.equal(fs.readFileSync(path.join(targetKb, "synced.md"), "utf8"), "from-tui");
  });
});

// ---------- 3-Layer Gating on All 6 New Wave 2 Tools + cosmos_delete_resource ----------

test("3-layer gating: all 6 new Wave 2 tools + cosmos_delete_resource enforce tiers, RPC/subagent blocks, and opt-ins", async () => {
  const expectedTiers = {
    cosmos_session_ops: "standard_mutating",
    cosmos_vfs_read: "read",
    cosmos_vfs_write: "standard_mutating",
    cosmos_kb_inspect: "read",
    cosmos_sync_kb: "infra_network",
    cosmos_upload_local_file: "local_file_upload",
    cosmos_delete_resource: "destructive_admin",
  };
  for (const [name, tier] of Object.entries(expectedTiers)) {
    assert.equal(COSMOS_TOOL_TIERS[name], tier);
  }

  const defaultSettings = makeSettings();
  const mock = makeMockPi();
  let clientCalls = 0;
  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: defaultSettings }),
    clientFactory: async () => {
      clientCalls += 1;
      return {};
    },
  });

  // Layer 1 active tool sync under default settings in TUI main session.
  const activeDefault = await syncCosmosActiveTools(mock.pi, makeTuiCtx(), defaultSettings);
  assert.equal(activeDefault.includes("cosmos_vfs_read"), true);
  assert.equal(activeDefault.includes("cosmos_kb_inspect"), true);
  assert.equal(activeDefault.includes("cosmos_session_ops"), true);
  assert.equal(activeDefault.includes("cosmos_vfs_write"), true);
  assert.equal(activeDefault.includes("cosmos_sync_kb"), false);
  assert.equal(activeDefault.includes("cosmos_upload_local_file"), false);
  assert.equal(activeDefault.includes("cosmos_delete_resource"), false);

  // Layer 1 in RPC session allows read tools only.
  const activeRpc = await syncCosmosActiveTools(mock.pi, makeRpcCtx(), makeSettings({ enableInfraNetworkTools: true, enableLocalFileUploadTool: true, enableDestructiveAdminTools: true }));
  assert.equal(activeRpc.includes("cosmos_vfs_read"), true);
  assert.equal(activeRpc.includes("cosmos_kb_inspect"), true);
  assert.equal(activeRpc.includes("cosmos_session_ops"), false);
  assert.equal(activeRpc.includes("cosmos_vfs_write"), false);
  assert.equal(activeRpc.includes("cosmos_sync_kb"), false);
  assert.equal(activeRpc.includes("cosmos_upload_local_file"), false);
  assert.equal(activeRpc.includes("cosmos_delete_resource"), false);

  // Layer 2 blocks subagent even for read tools, blocks RPC for mutating tools, blocks disabled opt-ins.
  for (const name of Object.keys(expectedTiers)) {
    assert.equal(checkCosmosToolCall(name, makeSubagentCtx(), makeSettings({ enableInfraNetworkTools: true, enableLocalFileUploadTool: true, enableDestructiveAdminTools: true }))?.block, true);
  }
  assert.equal(checkCosmosToolCall("cosmos_sync_kb", makeTuiCtx(), defaultSettings)?.block, true);
  assert.equal(checkCosmosToolCall("cosmos_upload_local_file", makeTuiCtx(), defaultSettings)?.block, true);
  assert.equal(checkCosmosToolCall("cosmos_delete_resource", makeTuiCtx(), defaultSettings)?.block, true);
  assert.equal(checkCosmosToolCall("cosmos_session_ops", makeRpcCtx(), defaultSettings)?.block, true);
  assert.equal(checkCosmosToolCall("cosmos_vfs_write", makeRpcCtx(), defaultSettings)?.block, true);

  // Layer 3 execute() fails closed before creating a client.
  for (const name of ["cosmos_sync_kb", "cosmos_upload_local_file", "cosmos_delete_resource"]) {
    const tool = mock.state.tools.get(name);
    const res = await tool.execute(`g-${name}`, {}, undefined, undefined, makeTuiCtx());
    assert.equal(res.isError, true, `${name} must fail closed when opt-in is disabled`);
  }
  assert.equal(clientCalls, 0);
});

// ---------- Wave 0 Regression Tests (S2-1, S2-8, S3-1, S3-2, S3-11) ----------

test("wave0 S2-1/S2-8: KB sync allows deleted tombstones, rejects live invisible/bidi/dotfiles leak-free, preserves ordinary VFS dotfiles", async () => {
  const heartPath = "notes/\u2764\uFE0F.md";
  const bidiPath = "notes/\u202Eabc.md";
  const contentB64 = Buffer.from("synthetic-kb", "utf8").toString("base64");

  // Ordinary VFS dotfiles keep working in validateVfsPath.
  assert.equal(validateVfsPath(".github/workflows/ci.yml"), ".github/workflows/ci.yml");
  assert.equal(validateVfsPath(".gitignore"), ".gitignore");

  // Deleted tombstones (variation selector and .gitkeep) succeed in fetchKbSyncSnapshot and applyKbSnapshotToDir.
  const tombstoneSnap = await fetchKbSyncSnapshot(makeMockTransport({
    postJson: async () => ({
      version: "v-tomb",
      files: [
        { path: heartPath, content: "", deleted: true },
        { path: ".gitkeep", content: "", deleted: true },
      ],
    }),
  }).transport);
  assert.equal(tombstoneSnap.files.length, 2);
  assert.equal(tombstoneSnap.nonDeletedCount, 0);

  await withAsyncTempDir("omp-kb-w0-tomb-", async (root) => {
    const kbDir = path.join(root, "kb");
    fs.mkdirSync(kbDir, { recursive: true });
    const applied = applyKbSnapshotToDir({
      targetDir: kbDir,
      snapshot: tombstoneSnap,
      allowedRoot: root,
    });
    assert.equal(applied.filesWritten, 0);
  });

  // Live variation selector, bidi override, .gitkeep, and .git/config are rejected in BOTH fetchKbSyncSnapshot (leak-free files[0] label) and applyKbSnapshotToDir (sanitized path).
  const liveBadPaths = [
    heartPath,
    bidiPath,
    ".gitkeep",
    ".git/config",
  ];
  for (const badPath of liveBadPaths) {
    await assert.rejects(
      () => fetchKbSyncSnapshot(makeMockTransport({
        postJson: async () => ({
          version: "v-bad",
          files: [{ path: badPath, content: contentB64, deleted: false }],
        }),
      }).transport),
      (err) => {
        assert.match(err.message, /files\[0\]/);
        assert.equal(err.message.includes(badPath), false, `fetchKbSyncSnapshot leaked raw remote path: ${err.message}`);
        assert.equal(err.message.includes(".gitkeep"), false);
        assert.equal(err.message.includes(".git/config"), false);
        assert.equal(err.message.includes("\u202E"), false);
        assert.equal(err.message.includes("\uFE0F"), false);
        return true;
      },
    );

    assert.throws(
      () => applyKbSnapshotToDir({
        targetDir: path.join(os.tmpdir(), "omp-kb-never-created"),
        snapshot: {
          version: "v-bad",
          files: [{ path: badPath, content: new Uint8Array([97]), sizeBytes: 1, deleted: false }],
          nonDeletedCount: 1,
          totalBytes: 1,
        },
        allowedRoot: os.tmpdir(),
      }),
      (err) => {
        assert.match(err.message, /disallowed|control|dot-segment/i);
        assert.equal(err.message.includes("\u202E"), false, "applyKbSnapshotToDir leaked raw bidi char");
        assert.equal(err.message.includes("\uFE0F"), false, "applyKbSnapshotToDir leaked raw variation selector");
        return true;
      },
    );
  }
});

test("wave0 S3-1/S3-11: cosmos_vfs_read and cosmos_kb_inspect frame untrusted outputs, flag pathAltered and nextPageTokenOmitted, and clean mutation returns", async () => {
  await withAsyncTempDir("omp-vfs-w0-", async (root) => {
    const localFile = path.join(root, "note.txt");
    fs.writeFileSync(localFile, "local-synth-content", "utf8");
    const dirtyPath = "docs/a  b\u200B.md";
    const dirtyToken = "tok\x1b[31m-1";
    const dirtyFileId = "fid\x1b[31m-9";
    const dirtyUrl = "https://app.synth.example/ok\x1b[31m";

    const mock = makeMockPi();
    registerCosmosTools(mock.pi, {
      loadSettings: () => ({ settings: makeSettings({ enableLocalFileUploadTool: true, enableInfraNetworkTools: true }) }),
      clientFactory: async () => ({
        resolveVfsFileIdentity: async () => ({
          filesystemId: "user\x1b[31m",
          spaceId: "sp\x1b[31m",
          ownerUserId: "u\x1b[31m",
          currentPath: dirtyPath,
          deleted: false,
          callerUserId: "c\x1b[31m",
        }),
        listVfsVersionedFiles: async () => ({
          files: [{ path: dirtyPath, versionCount: 2, latestTimestamp: "2026-12-28T00:00:00Z\x1b[31m", deleted: false }],
          nextPageToken: dirtyToken,
        }),
        listVfsFileVersions: async () => ({
          versions: [{ timestamp: "2026-12-28T00:00:00Z\x1b[31m", seq: 1, size: 5, modifiedBy: "alice\x1b[31m", modifiedByUserId: "u1\x1b[31m", modifiedByUserName: "Alice\x1b[31m", agentId: "ag1\x1b[31m" }],
          nextPageToken: dirtyToken,
        }),
        fetchVfsContent: async () => ({
          files: [{ path: dirtyPath, fileId: dirtyFileId, seq: 1, size: 5, content: new TextEncoder().encode("hello") }],
        }),
        getKbManifest: async () => ({
          version: "v1\x1b[31m",
          fileCount: 1,
          totalBytes: 5,
          sha256: "abc\x1b[31m",
        }),
        fetchKbSyncSnapshot: async () => ({
          version: "v1\x1b[31m",
          files: [{ path: "notes/a.md", content: new TextEncoder().encode("hi"), sizeBytes: 2, deleted: false }],
          nonDeletedCount: 1,
          totalBytes: 2,
        }),
        uploadVfsFile: async (p) => ({
          fileId: dirtyFileId,
          seq: 2,
          size: p.bytes.byteLength,
          sha256Hex: "deadbeef\x1b[31m",
        }),
        ensureVfsFileIdentity: async () => ({
          fileId: dirtyFileId,
          currentPath: dirtyPath,
          webAppBaseUrl: dirtyUrl,
          appPathPrefix: "/app\x1b[31m",
        }),
        syncKbToDir: async () => ({
          version: "v2\x1b[31m",
          targetDir: `${root}\x1b[31m`,
          filesWritten: 1,
          localFilesRemoved: 0,
        }),
      }),
    });
    const ctx = makeTuiCtx({ cwd: root, ui: { approve: async () => "once" } });
    const vfsRead = mock.state.tools.get("cosmos_vfs_read");
    const kbInspect = mock.state.tools.get("cosmos_kb_inspect");
    const vfsWrite = mock.state.tools.get("cosmos_vfs_write");
    const syncKb = mock.state.tools.get("cosmos_sync_kb");
    const uploadTool = mock.state.tools.get("cosmos_upload_local_file");

    const resolved = await vfsRead.execute("r-id", { action: "resolve_identity", fileId: "fid-1" }, undefined, undefined, ctx);
    assert.equal(resolved.details.untrusted, true);
    assert.equal(resolved.details.pathAltered, true);
    assert.match(resolved.details.note, /fileId/i);
    assert.equal(resolved.details.filesystemId.includes("\x1b"), false);

    const listed = await vfsRead.execute("r-list", { action: "list", filesystemId: "user", includeDeleted: true }, undefined, undefined, ctx);
    assert.equal(listed.details.untrusted, true);
    assert.equal(listed.details.files[0].pathAltered, true);
    assert.equal(listed.details.nextPageTokenOmitted, true);
    assert.equal("nextPageToken" in listed.details, false);
    assert.match(listed.details.note, /fileId/i);

    const versions = await vfsRead.execute("r-ver", { action: "list_versions", filesystemId: "user", path: "docs/a.md" }, undefined, undefined, ctx);
    assert.equal(versions.details.untrusted, true);
    assert.equal(versions.details.nextPageTokenOmitted, true);
    assert.equal(versions.details.versions[0].modifiedBy.includes("\x1b"), false);
    assert.equal(versions.details.versions[0].agentId.includes("\x1b"), false);

    const readRes = await vfsRead.execute("r-read", { action: "read", filesystemId: "user", path: "docs/a.md" }, undefined, undefined, ctx);
    assert.equal(readRes.details.untrusted, true);
    assert.equal(readRes.details.files[0].pathAltered, true);
    assert.equal(readRes.details.files[0].fileId.includes("\x1b"), false);
    assert.match(readRes.details.note, /fileId/i);

    const manifest = await kbInspect.execute("kb-m", { action: "manifest" }, undefined, undefined, ctx);
    assert.equal(manifest.details.untrusted, true);
    assert.equal(manifest.details.sha256.includes("\x1b"), false);

    const preview = await kbInspect.execute("kb-p", { action: "preview_sync" }, undefined, undefined, ctx);
    assert.equal(preview.details.untrusted, true);
    assert.equal(preview.details.version.includes("\x1b"), false);

    const commitRes = await vfsWrite.execute("w-c", { action: "commit_text", filesystemId: "user", path: "docs/a.md", content: "ok" }, undefined, undefined, ctx);
    assert.equal(commitRes.details.fileId.includes("\x1b"), false);
    assert.equal(commitRes.details.sha256Hex.includes("\x1b"), false);

    const ensureRes = await vfsWrite.execute("w-e", { action: "ensure_identity", filesystemId: "user", path: "docs/a.md" }, undefined, undefined, ctx);
    assert.equal(ensureRes.details.identity.fileId.includes("\x1b"), false);
    assert.equal(ensureRes.details.identity.pathAltered, true);
    assert.equal(ensureRes.details.identity.webAppBaseUrl.includes("\x1b"), false);
    assert.equal(ensureRes.details.identity.appPathPrefix.includes("\x1b"), false);

    const syncRes = await syncKb.execute("s-kb", { targetDir: path.join(root, "kb-out"), confirmPublish: true }, undefined, undefined, ctx);
    assert.equal(syncRes.details.version.includes("\x1b"), false);
    assert.equal(syncRes.details.targetDir.includes("\x1b"), false);

    const uploadRes = await uploadTool.execute("up-1", { target: "vfs", filesystemId: "user", filePath: "note.txt", vfsPath: "docs/note.txt" }, undefined, undefined, ctx);
    assert.equal(uploadRes.details.fileId.includes("\x1b"), false);
    assert.equal(uploadRes.details.sha256Hex.includes("\x1b"), false);
  });
});

test("wave0 S3-2: cosmos_vfs_write renders full payload (no 200-char clip) and enforces 32,000-char cap before approval", async () => {
  const prompts = [];
  let writeCalls = 0;
  let commentCalls = 0;
  const mock = makeMockPi();
  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: makeSettings() }),
    clientFactory: async () => ({
      uploadVfsFile: async (p) => {
        writeCalls += 1;
        return { fileId: "fid-cap", seq: 1, size: p.bytes.byteLength, sha256Hex: "0".repeat(64) };
      },
      appendVfsComment: async (p) => {
        commentCalls += 1;
        return { event: { kind: p.event.kind, eventId: "e1", commentId: "c1" } };
      },
    }),
  });
  const ctx = makeTuiCtx({
    ui: {
      approve: async (prompt) => {
        prompts.push(prompt);
        return "once";
      },
    },
  });
  const vfsWrite = mock.state.tools.get("cosmos_vfs_write");

  // Single line content has "│ " (2 chars) prefix, so 31,998 chars renders as exactly 32,000 chars.
  const exactContent = `${"x".repeat(31_990)}TAILMARK`;
  assert.equal(exactContent.length, 31_998);
  const exactRes = await vfsWrite.execute("cap-ok", { action: "commit_text", filesystemId: "user", path: "docs/cap.md", content: exactContent }, undefined, undefined, ctx);
  assert.equal(exactRes.isError, undefined);
  assert.equal(writeCalls, 1);
  assert.ok(prompts[0].full.includes("TAILMARK"), "full payload tail must not be clipped at 200 chars");

  // 31,999 chars renders as 32,001 chars -> rejected BEFORE approval with zero writes.
  const overContent = "y".repeat(31_999);
  const overRes = await vfsWrite.execute("cap-over", { action: "commit_text", filesystemId: "user", path: "docs/cap.md", content: overContent }, undefined, undefined, ctx);
  assert.equal(overRes.isError, true);
  assert.match(overRes.content[0].text, /32,000/);
  assert.equal(prompts.length, 1);
  assert.equal(writeCalls, 1);

  // append_comment also renders full payload past 200 chars and enforces the 32,000-char cap.
  const commentBody = `${"c".repeat(400)}ENDCOMMENT`;
  const okComment = await vfsWrite.execute("cm-ok", { action: "append_comment", filesystemId: "user", path: "docs/cap.md", kind: 5, commentId: "c1", anchorJson: '{"line":1}', body: commentBody }, undefined, undefined, ctx);
  assert.equal(okComment.isError, undefined);
  assert.ok(prompts[1].full.includes("ENDCOMMENT"));
  assert.equal(commentCalls, 1);

  const overComment = await vfsWrite.execute("cm-over", { action: "append_comment", filesystemId: "user", path: "docs/cap.md", kind: 5, commentId: "c1", anchorJson: '{"line":1}', body: "z".repeat(31_999) }, undefined, undefined, ctx);
  assert.equal(overComment.isError, true);
  assert.match(overComment.content[0].text, /32,000/);
  assert.equal(prompts.length, 2);
  assert.equal(commentCalls, 1);
});

test("wave0 A-7: cosmos_vfs_write keeps confirmed write successful when remote fileId is 50,000 chars", async () => {
  const mock = makeMockPi();
  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: makeSettings() }),
    clientFactory: async () => ({
      uploadVfsFile: async (p) => ({
        fileId: "f".repeat(50_000),
        seq: 7,
        size: p.bytes.byteLength,
        sha256Hex: "a".repeat(64),
      }),
    }),
  });
  const ctx = makeTuiCtx({ ui: { approve: async () => "once" } });
  const vfsWrite = mock.state.tools.get("cosmos_vfs_write");
  const res = await vfsWrite.execute(
    "a7-big-fid",
    { action: "commit_text", filesystemId: "user", path: "docs/big.md", content: "ok" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(res.isError, undefined);
  assert.equal(res.details.untrusted, true);
  assert.equal(res.details.fileIdOmitted, true);
  assert.equal("fileId" in res.details, false);
  assert.ok(JSON.stringify(res.details).length <= 32_000);
});

test("wave2 D-1: tool and TUI allow displayName variation selector while rejecting ZWJ in identifier fields", async () => {
  const renamed = [];
  const client = {
    getAgent: async (agentId) => ({ agentId, agentName: "Old", status: "IDLE" }),
    renameAgent: async (agentId, newName) => {
      renamed.push({ agentId, newName });
      return { agentId, agentName: newName, status: "IDLE" };
    },
  };
  const mock = makeMockPi();
  registerCosmosTools(mock.pi, {
    loadSettings: () => ({ settings: makeSettings() }),
    clientFactory: async () => client,
  });
  const ctx = makeTuiCtx({ ui: { approve: async () => "once" } });
  const renameTool = mock.state.tools.get("cosmos_rename_session");

  const okTool = await renameTool.execute(
    "d1-tool-ok",
    { agentId: "agent-01", newName: "Deploy ❤️" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(okTool.isError, undefined);
  assert.deepEqual(renamed[0], { agentId: "agent-01", newName: "Deploy ❤️" });

  const badTool = await renameTool.execute(
    "d1-tool-bad",
    { agentId: "api\u200Dkey", newName: "Deploy ❤️" },
    undefined,
    undefined,
    ctx,
  );
  assert.equal(badTool.isError, true);
  assert.match(badTool.content[0].text, /control or invisible characters/i);

  const deps = {
    loadSettings: () => makeSettings(),
    getClient: async () => client,
    runtime: {
      getAttachment: () => undefined,
      setAttachment: () => {},
      getOwnerContext: () => ctx,
      getSessionEpoch: () => 1,
    },
  };
  const ac = new AbortController();
  await runRenameSession(deps, ctx, "agent-02", "Deploy ❤️", ac.signal, "Old");
  assert.deepEqual(renamed[1], { agentId: "agent-02", newName: "Deploy ❤️" });

  await assert.rejects(
    () => runRenameSession(deps, ctx, "api\u200Dkey", "Deploy ❤️", ac.signal, "Old"),
    /control or invisible characters/i,
  );
  assert.equal(renamed.length, 2);
});
