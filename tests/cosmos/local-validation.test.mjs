import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { isExplicitRejectionError, parseResidentOverrides } from "../../cosmos/client-core.ts";
import { createWebhook } from "../../cosmos/client/automation.ts";
import { createBaseImage } from "../../cosmos/client/env.ts";
import {
  createPrivateNetwork,
  isNetworkRedactedKey,
  setPrivateNetworkSourceCidrs,
  updatePrivateNetwork,
} from "../../cosmos/client/networks.ts";
import { createSpace, updateSpace } from "../../cosmos/client/org.ts";
import { validateSingleLineInput } from "../../cosmos/tools-shared.ts";

function makeFailingTransport() {
  let calls = 0;
  return {
    get calls() {
      return calls;
    },
    async postJson() {
      calls += 1;
      throw new Error("transport should not have been called");
    },
  };
}

function makeRecordingTransport(responseFor) {
  const calls = [];
  return {
    calls,
    async postJson(endpoint, body) {
      calls.push({ endpoint, body });
      return responseFor(endpoint, body);
    },
  };
}

async function assertPreDispatchValidationError(fn) {
  const transport = makeFailingTransport();
  let caught;
  try {
    await fn(transport);
  } catch (err) {
    caught = err;
  }
  assert.ok(caught, "expected validation error to be thrown");
  assert.equal(transport.calls, 0, "expected 0 transport calls");
  assert.equal(caught.notDispatched, true, "expected err.notDispatched === true");
  assert.equal(
    isExplicitRejectionError(caught),
    true,
    "expected isExplicitRejectionError(err) === true",
  );
}

describe("C-1 pre-dispatch local validation errors", () => {
  it("automation: createWebhook rejects invalid type without dispatching", async () => {
    await assertPreDispatchValidationError((transport) =>
      createWebhook(transport, { type: "invalid" }),
    );
  });

  it("env: createBaseImage rejects invalid visibility without dispatching", async () => {
    await assertPreDispatchValidationError((transport) =>
      createBaseImage(transport, { displayName: "ok", visibility: "bad", repos: [] }),
    );
  });

  it("networks: setPrivateNetworkSourceCidrs rejects 0.0.0.0/0 without dispatching", async () => {
    await assertPreDispatchValidationError((transport) =>
      setPrivateNetworkSourceCidrs(transport, {
        tunnelId: "tun-synth-01",
        expectedVersion: 1,
        sourceCidrs: ["0.0.0.0/0"],
      }),
    );
  });

  it("org: createSpace rejects redacted placeholder without dispatching", async () => {
    await assertPreDispatchValidationError((transport) =>
      createSpace(transport, { displayName: "[REDACTED]" }),
    );
  });
});

describe("D-1 client display name validation", () => {
  const displayNames = ["Deploy ❤️", "می‌خواهم"];

  for (const name of displayNames) {
    it(`accepts ${JSON.stringify(name)} for org, env, and network display names`, async () => {
      const transport = makeRecordingTransport((endpoint, body) => {
        if (endpoint === "/cloud-spaces/spaces/create") {
          return { space: { space_id: "space-1", name: body.display_name } };
        }
        if (endpoint === "/cloud-environments/base-images/create") {
          return {
            environment: { id: "env-1", config: { display_name: body.config.display_name } },
          };
        }
        if (endpoint === "/cloud-networks/networks/create") {
          return { tunnel: { tunnel_id: "tun-1", name: body.name } };
        }
        throw new Error(`unexpected endpoint: ${endpoint}`);
      });

      const space = await createSpace(transport, { displayName: name });
      assert.equal(space.spaceId, "space-1");

      const env = await createBaseImage(transport, { displayName: name });
      assert.equal(env.imageId, "env-1");

      const created = await createPrivateNetwork(transport, { name });
      assert.equal(created.network.tunnelId, "tun-1");

      assert.equal(transport.calls[0].body.display_name, name);
      assert.equal(transport.calls[1].body.config.display_name, name);
      assert.equal(transport.calls[2].body.name, name);
    });
  }

  it("still rejects ZWJ in strict identifier/env-key fields", async () => {
    const zwjId = "api\u200Dkey";
    await assertPreDispatchValidationError((transport) =>
      updateSpace(transport, { spaceId: zwjId, displayName: "Valid" }),
    );
    await assertPreDispatchValidationError((transport) =>
      updatePrivateNetwork(transport, { tunnelId: zwjId, expectedVersion: 1, name: "Valid" }),
    );
    await assertPreDispatchValidationError((transport) =>
      createBaseImage(transport, {
        displayName: "Valid",
        envVarUpserts: [{ name: zwjId, value: "val" }],
      }),
    );
  });

  it("does not silently cap env/network display names at 120 chars when no limit is passed", async () => {
    const longName = "N".repeat(150);
    const transport = makeRecordingTransport((endpoint, body) => {
      if (endpoint === "/cloud-environments/base-images/create") {
        return {
          environment: { id: "env-long", config: { display_name: body.config.display_name } },
        };
      }
      if (endpoint === "/cloud-networks/networks/create") {
        return { tunnel: { tunnel_id: "tun-long", name: body.name } };
      }
      throw new Error(`unexpected endpoint: ${endpoint}`);
    });

    await createBaseImage(transport, { displayName: longName });
    await createPrivateNetwork(transport, { name: longName });

    assert.equal(transport.calls[0].body.config.display_name, longName);
    assert.equal(transport.calls[1].body.name, longName);
  });
});

describe("L-6 isNetworkRedactedKey export", () => {
  it("exempts tokenId while redacting installToken and apiKey", () => {
    assert.equal(isNetworkRedactedKey("tokenId"), false);
    assert.equal(isNetworkRedactedKey("installToken"), true);
    assert.equal(isNetworkRedactedKey("apiKey"), true);
  });
});

describe("L-7 default-valued vm_config precedence", () => {
  const defaultVmConfig = {
    clone_repos: [],
    install_user_secrets: false,
    timeout_seconds: 0,
    resources: { cpu_cores: 0, memory_mib: 0 },
  };

  it("falls through to daemon_vm_id when vm_config has only default values", () => {
    const parsed = parseResidentOverrides({
      daemon_vm_id: "d1",
      vm_config: defaultVmConfig,
    });
    assert.deepEqual(parsed?.environment, { type: "daemon", daemonVmId: "d1" });
  });

  it("lets non-default vm_config take precedence over daemon_vm_id", () => {
    const parsed = parseResidentOverrides({
      daemon_vm_id: "d1",
      vm_config: { base_image_id: "img-1" },
    });
    assert.deepEqual(parsed?.environment, {
      type: "base_image",
      baseImageId: "img-1",
      cpuCores: undefined,
      memoryMib: undefined,
    });
  });

  it("preserves existing behavior when no daemon_vm_id or daemon_pool_id is present", () => {
    const parsed = parseResidentOverrides({
      vm_config: defaultVmConfig,
    });
    assert.equal(parsed?.environment?.type, "base_image");
  });

  it("R3-9: handles deeply nested default vm_config.resources without stack overflow and falls through to daemon", () => {
    let deep = {};
    for (let i = 0; i < 20_000; i += 1) {
      deep = { nested: deep };
    }
    const parsed = parseResidentOverrides({
      daemon_vm_id: "d-deep",
      vm_config: { resources: deep },
    });
    assert.deepEqual(parsed?.environment, { type: "daemon", daemonVmId: "d-deep" });
  });

  it("R3-5: vm_config.resources non-default check is property-order-invariant alongside deep default extensions", () => {
    let deep = {};
    for (let i = 0; i < 1_500; i += 1) {
      deep = { nested: deep };
    }
    const cpuFirst = parseResidentOverrides({
      daemon_vm_id: "d-order",
      vm_config: { resources: { cpu_cores: 4, extension: deep } },
    });
    const extFirst = parseResidentOverrides({
      daemon_vm_id: "d-order",
      vm_config: { resources: { extension: deep, cpu_cores: 4 } },
    });
    assert.equal(cpuFirst?.environment?.type, "base_image");
    assert.equal(cpuFirst?.environment?.cpuCores, 4);
    assert.equal(extFirst?.environment?.type, "base_image");
    assert.equal(extFirst?.environment?.cpuCores, 4);

    // Wide-record permutation invariance: 1,023 empty child records + 1 nested non-default child.
    const wideFirst = { target: { enabled: true } };
    const wideLast = {};
    for (let i = 0; i < 1_024; i += 1) {
      wideFirst[`r${i}`] = {};
      wideLast[`r${i}`] = {};
    }
    wideLast.target = { enabled: true };
    const parsedWideFirst = parseResidentOverrides({
      daemon_vm_id: "d-wide",
      vm_config: { resources: wideFirst },
    });
    const parsedWideLast = parseResidentOverrides({
      daemon_vm_id: "d-wide",
      vm_config: { resources: wideLast },
    });
    assert.deepEqual(parsedWideFirst?.environment, parsedWideLast?.environment);
    // Direct scalar cpu_cores still wins regardless of 1,024 sibling empty records.
    const wideWithCpu = { ...wideLast, cpu_cores: 4 };
    const parsedWideCpu = parseResidentOverrides({
      daemon_vm_id: "d-wide",
      vm_config: { resources: wideWithCpu },
    });
    assert.equal(parsedWideCpu?.environment?.type, "base_image");
    assert.equal(parsedWideCpu?.environment?.cpuCores, 4);

    // Depth-2 sibling permutation invariance (R3-5): A has 1,021 empty children, B has nested target.
    const wideA = {};
    for (let i = 0; i < 1_021; i += 1) {
      wideA[`e${i}`] = {};
    }
    const targetB = { target: { enabled: true } };
    const ab = parseResidentOverrides({
      daemon_vm_id: "d-depth2",
      vm_config: { resources: { a: wideA, b: targetB } },
    });
    const ba = parseResidentOverrides({
      daemon_vm_id: "d-depth2",
      vm_config: { resources: { b: targetB, a: wideA } },
    });
    assert.deepEqual(ab?.environment, ba?.environment);
    assert.deepEqual(ab?.environment, { type: "daemon", daemonVmId: "d-depth2" });

    // Direct scalar on B at depth 1 still wins regardless of sibling order alongside wideA.
    const scalarB = { enabled: true };
    const abScalar = parseResidentOverrides({
      daemon_vm_id: "d-depth2",
      vm_config: { resources: { a: wideA, b: scalarB } },
    });
    const baScalar = parseResidentOverrides({
      daemon_vm_id: "d-depth2",
      vm_config: { resources: { b: scalarB, a: wideA } },
    });
    assert.equal(abScalar?.environment?.type, "base_image");
    assert.equal(baScalar?.environment?.type, "base_image");
  });
});

describe("R3-8 validateSingleLineInput displayName parity", () => {
  it("rejects leading/trailing BOM and control chars before trimming while accepting padded emoji display names", () => {
    for (const bad of ["\nDeploy\n", "\rDeploy", "\uFEFFDeploy ❤️", "Deploy\u2028", "\tDeploy"]) {
      assert.throws(
        () => validateSingleLineInput(bad, "name", { required: true, displayName: true }),
        /control or invisible characters/i,
      );
    }
    assert.equal(
      validateSingleLineInput("  Deploy ❤️  ", "name", { required: true, displayName: true }),
      "Deploy ❤️",
    );
  });
});
