import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROBE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(PROBE_DIR, "../..");
const BRAND_SYMBOL = Symbol.for("omp-augment.cosmos-protocol/v1");

function isInsideRepo(filePath, repoRoot) {
  const rel = path.relative(repoRoot, path.resolve(filePath));
  return rel.length > 0 && !rel.startsWith("..") && !path.isAbsolute(rel);
}

export default function liveCheckoutProbe(pi) {
  pi.on("session_start", async (_ev, ctx) => {
    let passed = false;
    try {
      const { InternalUrlRouter } = await import("@oh-my-pi/pi-coding-agent/internal-urls");
      const { AgentRegistry } = await import("@oh-my-pi/pi-coding-agent/registry/agent-registry");

      const router = InternalUrlRouter.instance();
      const handler = router.getHandler("cosmos");
      assert.ok(handler, "expected cosmos:// handler to be registered");
      assert.ok(
        BRAND_SYMBOL in handler,
        "expected cosmos:// handler to carry Symbol.for('omp-augment.cosmos-protocol/v1')",
      );

      const mainRef = AgentRegistry.global()
        .list()
        .find((ref) => ref.kind === "main" && ref.session !== null && ref.session !== undefined);
      assert.ok(mainRef?.session, "expected live main AgentSession in AgentRegistry");

      const runner = mainRef.session.extensionRunner;
      assert.ok(runner, "expected extensionRunner on live main AgentSession");

      // 1. Verify cosmos_list_sessions source path resolves inside this checkout.
      const listSessionsTool = runner
        .getAllRegisteredTools()
        .find((entry) => entry?.definition?.name === "cosmos_list_sessions");
      assert.ok(listSessionsTool, "expected cosmos_list_sessions tool to be registered");
      const toolSourcePath = listSessionsTool.sourceInfo?.path;
      assert.equal(
        typeof toolSourcePath,
        "string",
        "expected cosmos_list_sessions sourceInfo.path to be a string",
      );
      assert.ok(
        isInsideRepo(toolSourcePath, REPO_ROOT),
        `expected cosmos_list_sessions path inside ${REPO_ROOT}, got ${toolSourcePath}`,
      );

      // 2. Verify loaded extension's own linkSchemes contains "cosmos".
      const cosmosExt = runner
        .getLoadedExtensions()
        .find(
          (ext) =>
            typeof ext?.path === "string" &&
            isInsideRepo(ext.path, REPO_ROOT) &&
            ext.tools?.has?.("cosmos_list_sessions"),
        );
      assert.ok(cosmosExt, "expected loaded omp-augment extension entry");
      assert.ok(
        Array.isArray(cosmosExt.linkSchemes) && cosmosExt.linkSchemes.includes("cosmos"),
        `expected loaded extension linkSchemes to include "cosmos", got ${JSON.stringify(cosmosExt.linkSchemes)}`,
      );

      // 3. Verify first system prompt lists cosmos://.
      const promptDoc = handler.promptDoc({ subagent: false });
      assert.ok(promptDoc, "expected cosmos:// handler to provide a prompt line");
      assert.ok(
        ctx.getSystemPrompt().join("\n").includes(`- ${promptDoc}`),
        "expected first system prompt to list the cosmos:// handler's own line",
      );

      // 4. Verify reading cosmos:// through primary session's real read tool succeeds.
      const readTool = mainRef.session.getToolByName?.("read");
      assert.ok(readTool, "expected primary session read tool");
      const readResult = await readTool.execute("cosmos-probe-read", { path: "cosmos://" });
      const readText = (readResult?.content ?? [])
        .map((block) => (typeof block?.text === "string" ? block.text : ""))
        .join("\n");
      assert.ok(
        readText.includes("sessions") && readText.includes("vfs"),
        `expected cosmos:// listing from real read tool, got: ${readText.slice(0, 200)}`,
      );

      // 5. Verify direct resolve() without a session throws EACCES.
      await assert.rejects(
        () => handler.resolve({ href: "cosmos://", rawHref: "cosmos://" }),
        (err) => err?.code === "EACCES",
        "expected direct resolve() without session to throw EACCES",
      );

      // 6. Verify writeTier denies without attempting a write.
      const writeDecision = router.writeTier("cosmos://sessions", "probe", undefined);
      assert.equal(writeDecision?.policy, "deny", "expected writeTier to deny cosmos:// writes");

      passed = true;
    } catch (err) {
      console.error(
        "COSMOS_PROBE_FAIL",
        err instanceof Error ? (err.stack ?? err.message) : String(err),
      );
      process.exitCode = 1;
    } finally {
      if (passed) {
        console.error("COSMOS_PROBE_OK");
      }
      ctx.shutdown();
    }
  });
}
