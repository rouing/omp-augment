import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_DIR = path.resolve(__dirname, "../..");
const COSMOS_DIR = path.join(PLUGIN_DIR, "cosmos");
const LOCAL_AST_GREP_BIN = path.join(PLUGIN_DIR, "node_modules/.bin/ast-grep");
const AST_GREP_BIN = fs.existsSync(LOCAL_AST_GREP_BIN)
  ? LOCAL_AST_GREP_BIN
  : process.env.AST_GREP_BIN || "ast-grep";

const AST_IMPORT_RULES = [
  "id: import-stmt",
  "language: TypeScript",
  "rule:",
  "  kind: import_statement",
  "  has:",
  "    field: source",
  "    pattern: $SRC",
  "---",
  "id: export-stmt",
  "language: TypeScript",
  "rule:",
  "  kind: export_statement",
  "  has:",
  "    field: source",
  "    pattern: $SRC",
  "---",
  "id: dyn-import",
  "language: TypeScript",
  "rule:",
  "  kind: call_expression",
  "  all:",
  "    - has:",
  "        field: function",
  "        kind: import",
  "    - has:",
  "        field: arguments",
  "        has:",
  "          pattern: $ARG",
  "          not:",
  "            kind: comment",
  "  not:",
  "    inside:",
  "      stopBy: end",
  "      any:",
  "        - kind: type_query",
  "        - kind: type_alias_declaration",
  "        - kind: type_annotation",
  "        - kind: interface_declaration",
].join("\n");

const AST_DISALLOWED_RULES = [
  "id: any-type",
  "language: TypeScript",
  "rule:",
  "  kind: predefined_type",
  "  regex: ^any$",
  "---",
  "id: enum-decl",
  "language: TypeScript",
  "rule:",
  "  kind: enum_declaration",
  "---",
  "id: non-null",
  "language: TypeScript",
  "rule:",
  "  kind: non_null_expression",
].join("\n");

function listTsFilesRecursive(rootDir, relPrefix = "") {
  const out = [];
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listTsFilesRecursive(full, rel));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      out.push(rel);
    }
  }
  return out.sort();
}

function runAstGrepScan(rules, input) {
  const stdout = execFileSync(
    AST_GREP_BIN,
    ["scan", "--inline-rules", rules, "--json=stream", "--stdin"],
    { input, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 },
  );
  return stdout
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line));
}

function resolveCosmosRelative(fromRelFile, spec) {
  const fromDir = path.posix.dirname(fromRelFile);
  const joined = path.posix.normalize(path.posix.join(fromDir === "." ? "" : fromDir, spec));
  if (joined.startsWith("../") || joined === "..") {
    return null;
  }
  return joined;
}

const QUOTED_LITERAL_RE = /^(?:'([^'\\]*)'|"([^"\\]*)")$/;

function extractQuotedSpecifier(raw) {
  if (typeof raw !== "string") return null;
  const m = QUOTED_LITERAL_RE.exec(raw.trim());
  if (!m) return null;
  return m[1] ?? m[2] ?? null;
}

// Node stripTypeScriptTypes keeps `import {} from "./only-type.ts"` for `import { type A } from "./only-type.ts"`,
// so only top-level `import type` and `export type` clauses are excluded as type-only.
function isTypeOnlyImportStatement(text) {
  return /^import\s+type(?:\s*\{|\s*\*|\s+(?!from\b)[A-Za-z_$])/.test(text);
}

function isTypeOnlyExportStatement(text) {
  return /^export\s+type(?:\s*\{|\s*\*)/.test(text);
}

function extractRuntimeImports(fromRelFile, src) {
  const localDeps = new Set();
  const externalRuntimeDeps = new Set();
  const staticExternalDeps = new Set();
  const matches = runAstGrepScan(AST_IMPORT_RULES, src);

  for (const match of matches) {
    const text = String(match.text ?? "").trim();
    if (match.ruleId === "import-stmt" && isTypeOnlyImportStatement(text)) continue;
    if (match.ruleId === "export-stmt" && isTypeOnlyExportStatement(text)) continue;
    const rawSpec =
      match.ruleId === "dyn-import"
        ? match.metaVariables?.single?.ARG?.text
        : match.metaVariables?.single?.SRC?.text;
    const spec = extractQuotedSpecifier(rawSpec);
    if (!spec) {
      assert.fail(
        `${fromRelFile}: unable to extract static module specifier from ${match.ruleId}: ${text}`,
      );
    }
    if (spec.startsWith("./") || spec.startsWith("../")) {
      const resolved = resolveCosmosRelative(fromRelFile, spec);
      if (resolved) {
        localDeps.add(resolved);
      } else {
        externalRuntimeDeps.add(spec);
        if (match.ruleId !== "dyn-import") staticExternalDeps.add(spec);
      }
    } else {
      externalRuntimeDeps.add(spec);
      if (match.ruleId !== "dyn-import") staticExternalDeps.add(spec);
    }
  }

  return {
    localDeps: [...localDeps].sort(),
    externalRuntimeDeps: [...externalRuntimeDeps].sort(),
    staticExternalDeps: [...staticExternalDeps].sort(),
  };
}

const ALLOWED_RUNTIME_OMP_FILE = "protocol-router-adapter.ts";
const ALLOWED_RUNTIME_OMP_SPECIFIER = "@oh-my-pi/pi-coding-agent/internal-urls";

function isAllowedRuntimeOmpImport(relFile, specifier) {
  return relFile === ALLOWED_RUNTIME_OMP_FILE && specifier === ALLOWED_RUNTIME_OMP_SPECIFIER;
}

function assertAllowedOmpImports(relFile, externalRuntimeDeps, staticExternalDeps) {
  for (const ext of staticExternalDeps) {
    if (ext.startsWith("@oh-my-pi/")) {
      assert.fail(
        `${relFile} must not statically import ${ext} (use import type or dynamic import)`,
      );
    }
  }
  for (const ext of externalRuntimeDeps) {
    if (ext.startsWith("@oh-my-pi/")) {
      assert.equal(
        isAllowedRuntimeOmpImport(relFile, ext),
        true,
        `${relFile} must not runtime-import ${ext} (use import type only)`,
      );
    }
  }
}

function findRuntimeCycles(graph) {
  const visiting = new Set();
  const visited = new Set();
  const stack = [];
  const visit = (node) => {
    if (visited.has(node)) return null;
    if (visiting.has(node)) {
      const start = stack.indexOf(node);
      return [...stack.slice(start), node];
    }
    visiting.add(node);
    stack.push(node);
    for (const dep of graph.get(node) ?? []) {
      const cycle = visit(dep);
      if (cycle) return cycle;
    }
    stack.pop();
    visiting.delete(node);
    visited.add(node);
    return null;
  };
  for (const node of graph.keys()) {
    const cycle = visit(node);
    if (cycle) return cycle;
  }
  return null;
}

test("cosmos/architecture: recursive runtime import graph is acyclic and enforces leaf/domain -> facade layering", () => {
  const files = listTsFilesRecursive(COSMOS_DIR);
  assert.ok(files.length >= 15, `Expected at least 15 cosmos/**/*.ts files, found ${files.length}`);

  const facades = new Set(["client.ts", "tools.ts", "ui.ts"]);
  const allowedFacadeImporters = new Map([
    ["index.ts", new Set(["client.ts", "tools.ts", "ui.ts"])],
    ["tools.ts", new Set(["client.ts"])],
    ["ui.ts", new Set(["client.ts"])],
  ]);
  const allowedMutationLocalModules = new Set([
    "client-core.ts",
    "format.ts",
    "kb-sync.ts",
    "uploads.ts",
    "settings.ts",
    "tools-shared.ts",
    "types.ts",
  ]);
  const isAllowedMutationLocalDep = (dep) =>
    allowedMutationLocalModules.has(dep) ||
    dep.startsWith("client/") ||
    dep.startsWith("types/") ||
    dep.startsWith("mutations/");

  const fileSet = new Set(files);
  const graph = new Map();
  let mutationFileCount = 0;

  for (const relFile of files) {
    const src = fs.readFileSync(path.join(COSMOS_DIR, relFile), "utf8");
    const { localDeps, externalRuntimeDeps, staticExternalDeps } = extractRuntimeImports(
      relFile,
      src,
    );
    graph.set(relFile, localDeps);

    if (relFile === "redaction.ts") {
      assert.deepEqual(localDeps, [], "cosmos/redaction.ts must have 0 local runtime imports");
      assert.deepEqual(
        externalRuntimeDeps,
        [],
        "cosmos/redaction.ts must have 0 external/escaping runtime imports",
      );
    }

    // Only protocol-router-adapter.ts may dynamically import @oh-my-pi/pi-coding-agent/internal-urls;
    // static @oh-my-pi/* imports/re-exports are forbidden in every file.
    assertAllowedOmpImports(relFile, externalRuntimeDeps, staticExternalDeps);

    // Leaf & domain modules must never runtime-import any top-level facade.
    const allowedForFile = allowedFacadeImporters.get(relFile) ?? new Set();
    for (const dep of localDeps) {
      assert.ok(fileSet.has(dep), `${relFile} imports missing local cosmos module ${dep}`);
      if (facades.has(dep) && !allowedForFile.has(dep)) {
        assert.fail(`${relFile} must not runtime-import facade ${dep}`);
      }
    }

    // Decision #2: mutations/* may only runtime-import allowlisted leaf/shared/client/type/mutation modules.
    if (relFile.startsWith("mutations/")) {
      mutationFileCount += 1;
      for (const dep of localDeps) {
        assert.ok(
          isAllowedMutationLocalDep(dep),
          `${relFile} must not runtime-import ${dep} (mutations/* allowlist: client-core.ts, format.ts, kb-sync.ts, uploads.ts, settings.ts, tools-shared.ts, types.ts, client/*, types/*, mutations/*)`,
        );
      }
    }
  }

  assert.ok(mutationFileCount > 0, "Expected at least one cosmos/mutations/*.ts file");

  const cycle = findRuntimeCycles(graph);
  if (cycle) {
    assert.fail(`Runtime import cycle detected: ${cycle.join(" -> ")}`);
  }

  assert.ok(graph.has("redaction.ts"), "Expected cosmos/redaction.ts in runtime import graph");
  const redactionImporters = [];
  for (const [node, deps] of graph) {
    if (deps.includes("redaction.ts")) {
      redactionImporters.push(node);
    }
  }
  assert.deepEqual(
    redactionImporters,
    ["client-core.ts"],
    "cosmos/redaction.ts must only be runtime-imported by cosmos/client-core.ts",
  );
});

test("cosmos/architecture: zero explicit any, enum, non-null assertion (!), or legacy flat *-ops/ui-flows modules", () => {
  const cosmosFiles = listTsFilesRecursive(COSMOS_DIR);
  const removedLegacy = ["types-ops.ts", "client-ops.ts", "tools-ops.ts", "ui-flows.ts"];
  for (const legacy of removedLegacy) {
    assert.equal(
      cosmosFiles.includes(legacy),
      false,
      `Legacy flat file cosmos/${legacy} must be deleted`,
    );
  }

  const violations = [];
  for (const root of ["cosmos", "provider", "shared"]) {
    const rootDir = path.join(PLUGIN_DIR, root);
    for (const relFile of listTsFilesRecursive(rootDir)) {
      const src = fs.readFileSync(path.join(rootDir, relFile), "utf8");
      const matches = runAstGrepScan(AST_DISALLOWED_RULES, src);
      for (const match of matches) {
        const line = (match.range?.start?.line ?? 0) + 1;
        violations.push(
          `${root}/${relFile}:${line} matched disallowed AST rule ${match.ruleId}: ${match.text}`,
        );
      }
    }
  }
  assert.deepEqual(violations, [], `Disallowed AST constructs found:\n${violations.join("\n")}`);
});

test("cosmos/architecture: ast-grep runtime import extraction handles Node stripTypeScriptTypes edges, regex/template syntax, and synthetic cycles", () => {
  const sample = [
    "export type Foo = { a: string; b: number }",
    'export { c } from "./c.ts";',
    'import type { Baz } from "./baz.ts";',
    'import { type OnlyType } from "./only-type.ts";',
    'import { realVal, type MixedType } from "./mixed.ts";',
    'import{a}from"./a.ts";',
    'import "./d.ts" /* a */;',
    'import data from "./e.json" with { type: "json" };',
    'const re = /"/g; export { b } from "./b.ts";',
    "const tpl = `",
    'import { fake } from "./fake.ts";',
    "`;",
    'const dyn = () => import("./dynamic.ts");',
    'const dynComment = () => import(/* local */ "./dyn-comment.ts");',
    'const dynComma = () => import("./dyn-comma.ts",);',
    'type TypeDyn = typeof import("./type-only-dyn.ts");',
    'type TypeDyn2 = import("./type-only-dyn2.ts").Bar;',
    'import { ext } from "../../shared/ext.ts";',
  ].join("\n");
  const { localDeps, externalRuntimeDeps } = extractRuntimeImports("client/sample.ts", sample);
  assert.deepEqual(externalRuntimeDeps, ["../../shared/ext.ts"]);
  assert.deepEqual(localDeps, [
    "client/a.ts",
    "client/b.ts",
    "client/c.ts",
    "client/d.ts",
    "client/dyn-comma.ts",
    "client/dyn-comment.ts",
    "client/dynamic.ts",
    "client/e.json",
    "client/mixed.ts",
    "client/only-type.ts",
  ]);

  assert.throws(
    () => extractRuntimeImports("client/bad.ts", "const bad = import(`./${x}.ts`);"),
    /unable to extract static module specifier/i,
  );

  const srcA = 'import { b } from "./b.ts"; export const a = b;';
  const srcB = 'export const loadA = () => import(/* local */ "./a.ts");';
  const graph = new Map([
    ["a.ts", extractRuntimeImports("a.ts", srcA).localDeps],
    ["b.ts", extractRuntimeImports("b.ts", srcB).localDeps],
  ]);
  assert.deepEqual(findRuntimeCycles(graph), ["a.ts", "b.ts", "a.ts"]);

  assert.equal(
    isAllowedRuntimeOmpImport(
      "protocol-router-adapter.ts",
      "@oh-my-pi/pi-coding-agent/internal-urls",
    ),
    true,
  );
  assert.equal(
    isAllowedRuntimeOmpImport("protocol.ts", "@oh-my-pi/pi-coding-agent/internal-urls"),
    false,
  );
  assert.equal(
    isAllowedRuntimeOmpImport("index.ts", "@oh-my-pi/pi-coding-agent/internal-urls"),
    false,
  );
  assert.equal(
    isAllowedRuntimeOmpImport(
      "tools/protocol-router-adapter.ts",
      "@oh-my-pi/pi-coding-agent/internal-urls",
    ),
    false,
  );
  assert.equal(
    isAllowedRuntimeOmpImport("protocol-router-adapter.ts", "@oh-my-pi/pi-coding-agent"),
    false,
  );
  assert.equal(
    isAllowedRuntimeOmpImport("protocol-router-adapter.ts", "@oh-my-pi/pi-natives"),
    false,
  );
  assert.equal(
    isAllowedRuntimeOmpImport(
      "protocol-router-adapter.ts",
      "@oh-my-pi/pi-coding-agent/internal-urls/extra",
    ),
    false,
  );

  // Permitted subpath: static import/re-export forms must be reported in staticExternalDeps and rejected;
  // dynamic import() must stay out of staticExternalDeps and pass only for protocol-router-adapter.ts.
  const staticFixtures = [
    `import * as x from "${ALLOWED_RUNTIME_OMP_SPECIFIER}";`,
    `import "${ALLOWED_RUNTIME_OMP_SPECIFIER}";`,
    `export { a } from "${ALLOWED_RUNTIME_OMP_SPECIFIER}";`,
  ];
  for (const src of staticFixtures) {
    const parsed = extractRuntimeImports(ALLOWED_RUNTIME_OMP_FILE, src);
    assert.deepEqual(parsed.staticExternalDeps, [ALLOWED_RUNTIME_OMP_SPECIFIER], src);
    assert.deepEqual(parsed.externalRuntimeDeps, [ALLOWED_RUNTIME_OMP_SPECIFIER], src);
    assert.throws(
      () =>
        assertAllowedOmpImports(
          ALLOWED_RUNTIME_OMP_FILE,
          parsed.externalRuntimeDeps,
          parsed.staticExternalDeps,
        ),
      /must not statically import/,
      src,
    );
  }
  const dynFixture = `const load = () => import("${ALLOWED_RUNTIME_OMP_SPECIFIER}");`;
  const dynParsed = extractRuntimeImports(ALLOWED_RUNTIME_OMP_FILE, dynFixture);
  assert.deepEqual(dynParsed.staticExternalDeps, []);
  assert.deepEqual(dynParsed.externalRuntimeDeps, [ALLOWED_RUNTIME_OMP_SPECIFIER]);
  assert.doesNotThrow(() =>
    assertAllowedOmpImports(
      ALLOWED_RUNTIME_OMP_FILE,
      dynParsed.externalRuntimeDeps,
      dynParsed.staticExternalDeps,
    ),
  );
  assert.throws(
    () =>
      assertAllowedOmpImports(
        "protocol.ts",
        dynParsed.externalRuntimeDeps,
        dynParsed.staticExternalDeps,
      ),
    /must not runtime-import/,
  );
});
