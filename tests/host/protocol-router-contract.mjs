import assert from "node:assert/strict";
import { InternalUrlRouter } from "@oh-my-pi/pi-coding-agent/internal-urls";
import {
  InternalUrlFilesystem,
  joinUrlPath,
} from "@oh-my-pi/pi-coding-agent/internal-urls/url-filesystem";
import { ShellFsOp } from "@oh-my-pi/pi-natives";
import { CosmosApiError } from "../../cosmos/client-core.ts";
import {
  COSMOS_PROTOCOL_SCHEME,
  COSMOS_PROTOCOL_SPEC,
  CosmosProtocolError,
} from "../../cosmos/protocol-contract.ts";
import { createCosmosProtocolOwner } from "../../cosmos/protocol-owner.ts";
import { createInternalUrlRouterBinding } from "../../cosmos/protocol-router-adapter.ts";
import { CosmosProtocolHandler } from "../../cosmos/protocol.ts";
import { makeFakeTransport, makeSettings, SYNTHETIC_CREDS } from "../cosmos/helpers.mjs";

const POSIX_ERROR_CASES = [
  ["EACCES", "Access denied"],
  ["EINVAL", "malformed % escapes"],
  ["ENOENT", "No such resource"],
  ["ENOTDIR", "Not a directory"],
  ["ENOTSUP", "Domain unsupported"],
  ["EIO", "Service unavailable (503)"],
];

async function main() {
  const router = InternalUrlRouter.instance();
  assert.equal(router.isBuiltin(COSMOS_PROTOCOL_SCHEME), false, "cosmos must not be builtin");
  assert.equal(
    router.getHandler(COSMOS_PROTOCOL_SCHEME),
    undefined,
    "cosmos must not be pre-registered before host gate",
  );

  const seenUrls = [];
  let nextError = null;
  const fixtureHandler = {
    scheme: COSMOS_PROTOCOL_SCHEME,
    spec: COSMOS_PROTOCOL_SPEC,
    async resolve(url) {
      seenUrls.push(url.rawHref ?? url.href);
      if (nextError) {
        const err = nextError;
        nextError = null;
        throw err;
      }
      return {
        url: url.href,
        content: "fixture-ok",
        contentType: "text/plain",
        isDirectory: true,
        immutable: true,
      };
    },
    async readDirectory() {
      return [];
    },
  };

  let registered = false;
  try {
    router.register(fixtureHandler);
    registered = true;

    assert.equal(router.isBuiltin(COSMOS_PROTOCOL_SCHEME), false);
    assert.equal(router.getHandler(COSMOS_PROTOCOL_SCHEME), fixtureHandler);

    // Single-colon link scheme must never match the protocol router.
    assert.equal(router.canHandle("cosmos:session/abc"), false);
    assert.equal(router.canHandle("cosmos://sessions"), true);

    // Write policy is strictly denied and write() throws read-only error.
    const decision = router.writeTier("cosmos://sessions", "x", undefined);
    assert.equal(typeof decision, "object");
    assert.equal(decision.policy, "deny");
    await assert.rejects(() => router.write("cosmos://sessions", "x"), /read-only/i);

    // Read selectors peel cleanly without disturbing %3A inside query values.
    assert.deepEqual(router.split("cosmos://vfs/user/a.md:1-20"), {
      path: "cosmos://vfs/user/a.md",
      sel: "1-20",
    });
    assert.deepEqual(router.split("cosmos://vfs/user/a.md?version=2026-12-31T12%3A30%3A00Z:1-20"), {
      path: "cosmos://vfs/user/a.md?version=2026-12-31T12%3A30%3A00Z",
      sel: "1-20",
    });

    const urlFs = new InternalUrlFilesystem({
      context: { sessionId: "fixture-session" },
      tier: "read",
    });

    // pathAuthority: true lets `..` collapse across the first segment without popping authority.
    seenUrls.length = 0;
    const stat = await urlFs.stat("cosmos://vfs/user/..");
    assert.equal(stat.type, "directory");
    assert.equal(seenUrls.at(-1), "cosmos://vfs");

    // Explicit CosmosProtocolError.code overrides InternalUrlFilesystem regex guessing.
    for (const [expectedCode, message] of POSIX_ERROR_CASES) {
      nextError = new CosmosProtocolError(expectedCode, message);
      await assert.rejects(
        () => urlFs.stat(`cosmos://sessions/err-${expectedCode.toLowerCase()}`),
        (err) => {
          assert.equal(
            err?.code,
            expectedCode,
            `Expected POSIX code ${expectedCode} for "${message}", got ${String(err?.code)}`,
          );
          return true;
        },
      );
    }
  } finally {
    if (registered) {
      assert.equal(router.unregister(COSMOS_PROTOCOL_SCHEME), true);
      assert.equal(router.getHandler(COSMOS_PROTOCOL_SCHEME), undefined);
    }
  }

  // Real CosmosProtocolHandler integration through InternalUrlRouter + InternalUrlFilesystem.
  const hostCalls = [];
  const fakeTransport = makeFakeTransport(
    {
      "/cloud-agents/agents/list": {
        agents: [
          { agent_id: "sess-host-1", agent_name: "Host Synth", status: "IDLE" },
          { agent_id: "log:2026-12-31", agent_name: "Date ID", status: "IDLE" },
          { agent_id: "note:1-3:raw,9", agent_name: "Bad Sel", status: "IDLE" },
          { agent_id: "note:img", agent_name: "Bad Img", status: "IDLE" },
        ],
      },
      "/cloud-agents/agents/get": (body) => ({
        agent: { agent_id: body.agent_id, agent_name: `name-${body.agent_id}`, status: "IDLE" },
      }),
      "/cloud-agents/agents/get-messages": {
        messages: [{ role: "assistant", content: [{ type: "text", text: "hello-host" }] }],
      },
      "/cloud-agents/vfs/fetch-changes": {
        latest_seq: 4,
        changes: [
          { path: "docs/note.md", seq: 1, size: 5 },
          { path: "docs/foo:bar.md", seq: 2, size: 5 },
          { path: "docs/log:2026-12-31", seq: 3, size: 5 },
          { path: "docs/bad:L10", seq: 4, size: 5 },
        ],
      },
      "/cloud-agents/vfs/fetch-content": (body) => ({
        files: [
          {
            path: body.paths[0],
            content: Buffer.from(`content:${body.paths[0]}`).toString("base64"),
            seq: 1,
          },
        ],
      }),
      "/cloud-agents/kb/manifest": { manifest: { version: "v1", sha256: "abc" } },
      "/cloud-agents/kb/sync": {
        version: "v1",
        files: [
          {
            path: "guides/intro.md",
            deleted: false,
            size_bytes: 5,
            content: Buffer.from("intro").toString("base64"),
          },
          {
            path: "guides/ref:2026-12-31",
            deleted: false,
            size_bytes: 3,
            content: Buffer.from("ref").toString("base64"),
          },
          {
            path: "guides/bad:1..5",
            deleted: false,
            size_bytes: 3,
            content: Buffer.from("bad").toString("base64"),
          },
        ],
      },
      "/cloud-residents/residents/list": new CosmosApiError({
        message: "Residents unavailable",
        status: 404,
        code: "HTTP_404",
        retryable: false,
        endpoint: "/cloud-residents/residents/list",
        fromServer: true,
      }),
    },
    { onCall: (call) => hostCalls.push(call) },
  );

  const ownListSessionsDefinition = { name: "cosmos_list_sessions" };
  const sessionId = "sess-host-main";
  const agentId = "agent-host-main";
  const sessionManager = { getSessionId: () => sessionId };
  const agentSession = {
    extensionRunner: { getAllRegisteredTools: () => [{ definition: ownListSessionsDefinition }] },
  };
  const agentRegistry = {
    get: (id) => (id === agentId ? { kind: "main", session: agentSession } : undefined),
  };

  let realHandler;
  const binding = createInternalUrlRouterBinding({
    loader: async () => ({ InternalUrlRouter }),
    staticDocs: {
      promptDoc: (host) => realHandler.promptDoc(host),
      promptReference: () => realHandler.promptReference(),
    },
  });
  const owner = createCosmosProtocolOwner({
    binding,
    getOwnerContext: () => ({ agent: { kind: "main", id: agentId }, sessionManager }),
    getSessionEpoch: () => 1,
    loadSettings: () => ({ settings: makeSettings() }),
    ownListSessionsDefinition,
    resolveCredentials: async () => SYNTHETIC_CREDS,
    createTransport: () => fakeTransport.transport,
    handlers: {
      resolve: (url, ctx) => realHandler.resolve(url, ctx),
      readDirectory: (url, ctx) => realHandler.readDirectory(url, ctx),
      complete: (query, ctx) => realHandler.complete(query, ctx),
    },
  });
  realHandler = new CosmosProtocolHandler({
    owner,
    loadSettings: () => ({ settings: makeSettings() }),
  });

  try {
    const attached = await binding.attach();
    assert.equal(attached.status, "registered");
    assert.equal(
      owner.refreshLease({ agent: { kind: "main", id: agentId }, sessionManager }),
      true,
    );

    const baseHost = {
      skillUriAccess: false,
      ruleCount: 0,
      securityEnabled: false,
      settingsApproval: false,
    };
    const mainLines = router.describe({ ...baseHost, subagent: false });
    assert.equal(
      mainLines.some((line) => line.includes("cosmos://")),
      true,
      "main session describe() must include cosmos://",
    );
    const subLines = router.describe({ ...baseHost, subagent: true });
    assert.equal(
      subLines.some((line) => line.includes("cosmos://")),
      false,
      "subagent describe() must omit cosmos://",
    );

    const realFs = new InternalUrlFilesystem({
      context: {
        sessionId,
        agentRegistry,
        session: {
          advisor: false,
          taskDepth: 0,
          tanFork: false,
          workPoolWorker: false,
          isDisposed: () => false,
          registerDisposeCallback: () => () => {},
          getSessionId: () => sessionId,
          getAgentId: () => agentId,
          getAgentSession: () => agentSession,
          sessionManager,
          agentRegistry,
        },
      },
      tier: "read",
    });

    // stat + stat + open on one document must issue only one fetch pair.
    const stat1 = await realFs.stat("cosmos://sessions/sess-host-1");
    assert.equal(stat1.type, "file");
    const stat2 = await realFs.stat("cosmos://sessions/sess-host-1");
    assert.equal(stat2.type, "file");
    const openResp = await realFs.handle({
      op: ShellFsOp.Open,
      path: "cosmos://sessions/sess-host-1",
      open: { read: true },
    });
    assert.equal(typeof openResp.handle, "number");
    await realFs.handle({ op: ShellFsOp.Close, handle: openResp.handle });
    assert.equal(
      hostCalls.filter((c) => c.endpoint === "/cloud-agents/agents/get").length,
      1,
      "stat/stat/open must fetch agent once",
    );
    assert.equal(
      hostCalls.filter((c) => c.endpoint === "/cloud-agents/agents/get-messages").length,
      1,
      "stat/stat/open must fetch messages once",
    );

    // Unavailable directory returns ENOTSUP through real InternalUrlFilesystem.
    const readDirResp = await realFs.handle({
      op: ShellFsOp.ReadDir,
      path: "cosmos://residents",
    });
    assert.equal(readDirResp.error?.code, "ENOTSUP");

    // Name closure through real ReadDir, joinUrlPath, router.split(), and stat/open.
    for (const dirPath of ["cosmos://sessions", "cosmos://vfs/user/docs", "cosmos://kb/guides"]) {
      const listing = await realFs.handle({ op: ShellFsOp.ReadDir, path: dirPath });
      assert.equal(listing.error, undefined, `${dirPath} ReadDir failed`);
      assert.ok(listing.entries.length > 0, `${dirPath} should emit entries`);
      for (const entry of listing.entries) {
        const childUrl = joinUrlPath(dirPath, entry.name);
        const split = router.split(childUrl);
        assert.equal(
          split.sel,
          undefined,
          `Emitted child ${childUrl} unexpectedly peeled selector ${String(split.sel)}`,
        );
        const childStat = await realFs.stat(childUrl);
        assert.equal(
          childStat.type,
          entry.fileType === "dir" ? "directory" : "file",
          `${childUrl} type mismatch`,
        );
        if (dirPath === "cosmos://vfs/user/docs") {
          const handle = await realFs.handle({
            op: ShellFsOp.Open,
            path: childUrl,
            open: { read: true },
          });
          assert.equal(typeof handle.handle, "number");
          const read = await realFs.handle({
            op: ShellFsOp.Read,
            handle: handle.handle,
            offset: 0,
            length: 4096,
          });
          await realFs.handle({ op: ShellFsOp.Close, handle: handle.handle });
          const text = Buffer.from(read.data ?? []).toString("utf8");
          assert.match(
            text,
            new RegExp(`content:docs/${entry.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`),
          );
        }
      }
    }
  } finally {
    owner.disposeOwner();
    assert.equal(router.getHandler(COSMOS_PROTOCOL_SCHEME), undefined);
  }

  console.log("protocol-router-contract: ok");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
