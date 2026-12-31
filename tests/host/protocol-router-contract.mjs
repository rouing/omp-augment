import assert from "node:assert/strict";
import { InternalUrlRouter } from "@oh-my-pi/pi-coding-agent/internal-urls";
import { InternalUrlFilesystem } from "@oh-my-pi/pi-coding-agent/internal-urls/url-filesystem";
import {
  COSMOS_PROTOCOL_SCHEME,
  COSMOS_PROTOCOL_SPEC,
  CosmosProtocolError,
} from "../../cosmos/protocol-contract.ts";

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

  console.log("protocol-router-contract: ok");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
