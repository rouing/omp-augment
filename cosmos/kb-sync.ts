/**
 * @module cosmos/kb-sync
 * Async local Knowledge Base sync with recursive dead-lock claims, digest-bound approval,
 * and identity-checked atomic directory swaps.
 * Depends on `client-core`, `types`, and `uploads` (`isStrictlyInsideDir`); enforces path containment and refuses symlink/root/home targets.
 */

import { createHash, randomUUID } from "node:crypto";
import { constants as fsConstants, type BigIntStats, type Stats } from "node:fs";
import {
  lstat,
  mkdir,
  open as openFile,
  readdir,
  readlink,
  realpath,
  rename,
  rm,
  unlink,
  type FileHandle,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import {
  CosmosApiError,
  SINGLE_LINE_DISALLOWED_RE,
  assertStructuralVfsPath,
  makeConflictError,
  makeInputError,
  makeInvalidResponseError,
  sanitizeErrorSnippet,
} from "./client-core.ts";
import { isRecord } from "./types/core.ts";
import {
  MAX_KB_SYNC_FILES,
  MAX_KB_SYNC_TOTAL_BYTES,
  type ApplyKbSnapshotParams,
  type CosmosKbFileEntry,
  type CosmosKbLocalEntry,
  type CosmosKbLocalPlan,
  type CosmosKbLocalSyncResult,
  type CosmosKbSnapshot,
} from "./types/vfs-kb.ts";
import { isStrictlyInsideDir } from "./uploads.ts";

const KB_ENDPOINT = "/cloud-agents/kb/sync";
const KB_STATE_FILE = ".kb-state";
const KB_STATE_SCHEMA_VERSION = 1;
const HASH_READ_CHUNK_BYTES = 64 * 1024;
const MAX_KB_STATE_BYTES = 16 * 1024 * 1024;
const MAX_LOCK_FILE_BYTES = 4_096;
const MAX_LOCK_CLAIM_DEPTH = 4;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SCOPED_KB_DIR_RE = /^\.kb-(?:stage|backup)-[0-9a-f]{16}-/;
const STAGE_OWNER_SUFFIX_RE = /^(\d+)-[A-Za-z0-9-]+$/;

interface KbLockMeta {
  readonly pid: number;
  readonly host: string;
  readonly nonce: string;
  readonly createdAt: string;
}

interface ParentBackupEntry {
  readonly path: string;
  readonly isRealDir: boolean;
}

interface ParentStageEntry {
  readonly path: string;
  readonly pid: number;
}

interface ParentKbArtifacts {
  readonly matchingBackups: ParentBackupEntry[];
  readonly matchingStages: ParentStageEntry[];
  readonly legacyUnscopedDirs: string[];
}

interface AcquiredKbLock {
  readonly lockPath: string;
  readonly nonce: string;
}

interface KbStateSnapshot {
  readonly files: Record<string, string> | undefined;
  readonly rawSha256: string | undefined;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return err instanceof Error && "code" in err && (err as NodeJS.ErrnoException).code === code;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  if (signal.reason instanceof Error) throw signal.reason;
  throw new DOMException("KB sync aborted.", "AbortError");
}

function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 16);
}

function formatDirIdentity(st: BigIntStats): string {
  return `${st.dev}:${st.ino}`;
}

async function safeRealpathIfExists(p: string): Promise<string | undefined> {
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing path before root/home/parent checks
    return await realpath(p);
  } catch (err) {
    if (isErrnoCode(err, "ENOENT")) return undefined;
    throw err;
  }
}

async function lstatIfExists(p: string): Promise<Stats | undefined> {
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- inspecting path without following symlink leaf
    return await lstat(p);
  } catch (err) {
    if (isErrnoCode(err, "ENOENT")) return undefined;
    throw err;
  }
}

async function lstatBigIntIfExists(p: string): Promise<BigIntStats | undefined> {
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- inspecting path identity without following symlink leaf
    return await lstat(p, { bigint: true });
  } catch (err) {
    if (isErrnoCode(err, "ENOENT")) return undefined;
    throw err;
  }
}

async function isDirIdentityMatch(dirPath: string, expected: string): Promise<boolean> {
  const st = await lstatBigIntIfExists(dirPath);
  return (
    st !== undefined &&
    !st.isSymbolicLink() &&
    st.isDirectory() &&
    formatDirIdentity(st) === expected
  );
}

async function assertDirIdentity(
  dirPath: string,
  expected: string,
  message: string,
): Promise<void> {
  if (!(await isDirIdentityMatch(dirPath, expected))) {
    throw makeConflictError(message, KB_ENDPOINT, true);
  }
}

async function withRegularFileNoFollow<T>(
  filePath: string,
  fn: (handle: FileHandle, st: Stats) => Promise<T>,
): Promise<T> {
  const flags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK;
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- opened with O_RDONLY | O_NOFOLLOW | O_NONBLOCK inside validated path
  const handle = await openFile(filePath, flags);
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      throw makeInputError(
        `KB target contains non-regular file "${sanitizeErrorSnippet(filePath)}".`,
        KB_ENDPOINT,
      );
    }
    return await fn(handle, st);
  } finally {
    await handle.close();
  }
}

async function readRegularFileNoFollow(
  filePath: string,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<Buffer> {
  return withRegularFileNoFollow(filePath, async (handle, st) => {
    if (st.size > maxBytes) {
      throw new Error(`File "${sanitizeErrorSnippet(filePath)}" exceeds ${maxBytes} bytes.`);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.min(HASH_READ_CHUNK_BYTES, Math.max(1, maxBytes)));
    while (true) {
      throwIfAborted(signal);
      const { bytesRead } = await handle.read(buf, 0, buf.byteLength, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`File "${sanitizeErrorSnippet(filePath)}" exceeds ${maxBytes} bytes.`);
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    return total === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, total);
  });
}

async function hashRegularFile(filePath: string, signal?: AbortSignal): Promise<string> {
  return withRegularFileNoFollow(filePath, async (handle) => {
    const hash = createHash("sha256");
    const buf = Buffer.allocUnsafe(HASH_READ_CHUNK_BYTES);
    while (true) {
      throwIfAborted(signal);
      const { bytesRead } = await handle.read(buf, 0, buf.byteLength, null);
      if (bytesRead === 0) break;
      hash.update(buf.subarray(0, bytesRead));
    }
    return hash.digest("hex");
  });
}

async function writeExclusiveFile(
  filePath: string,
  data: Uint8Array,
  signal?: AbortSignal,
): Promise<void> {
  const flags =
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW;
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- creating exclusive non-symlink file inside validated directory
  const handle = await openFile(filePath, flags, 0o600);
  let succeeded = false;
  let closed = false;
  try {
    let offset = 0;
    while (offset < data.byteLength) {
      throwIfAborted(signal);
      const { bytesWritten } = await handle.write(data, offset, data.byteLength - offset);
      if (bytesWritten <= 0) throw new Error(`Short write while writing ${filePath}.`);
      offset += bytesWritten;
    }
    closed = true;
    await handle.close();
    succeeded = true;
  } finally {
    try {
      if (!closed) await handle.close();
    } finally {
      if (!succeeded) {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- removing partial file created by this call after write failure
        await unlink(filePath).catch(() => {});
      }
    }
  }
}

/**
 * Validates that a KB sync relative path avoids the reserved state file, disallowed
 * control/bidi/format characters, and leading-dot segments.
 * Throws a 502 invalid-response error for `errorKind: "response"` or an input error for `"input"`.
 */
export function assertSafeKbSyncRelativePath(
  validPath: string,
  label: string,
  endpoint: string,
  errorKind: "response" | "input",
): void {
  const throwErr = (message: string): never => {
    throw errorKind === "response"
      ? makeInvalidResponseError(message, 502, endpoint)
      : makeInputError(message, endpoint);
  };
  if (validPath === KB_STATE_FILE || validPath.startsWith(`${KB_STATE_FILE}/`)) {
    throwErr(`KB sync contains reserved path at ${label} in ${endpoint}.`);
  }
  if (SINGLE_LINE_DISALLOWED_RE.test(validPath)) {
    throwErr(
      `KB sync path contains disallowed control, bidi, line-separator, or invisible format characters at ${label} in ${endpoint}.`,
    );
  }
  if (validPath.split("/").some((segment) => segment.startsWith("."))) {
    throwErr(`KB sync path contains disallowed dot-segment at ${label} in ${endpoint}.`);
  }
}

async function resolveAndCheckAllowedRoot(resolved: string, allowedRoot?: string): Promise<string> {
  if (!allowedRoot || allowedRoot.trim().length === 0) {
    throw makeInputError(
      "KB sync requires a non-empty allowedRoot when restricted to root.",
      KB_ENDPOINT,
    );
  }
  let rootReal: string;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing caller-supplied allowedRoot before containment checks
    rootReal = await realpath(allowedRoot);
  } catch {
    throw makeInputError("KB sync allowedRoot does not exist or cannot be resolved.", KB_ENDPOINT);
  }
  if (!isStrictlyInsideDir(resolved, rootReal)) {
    throw makeInputError("KB targetDir must be strictly inside allowedRoot.", KB_ENDPOINT);
  }
  if (
    path
      .relative(rootReal, resolved)
      .split(path.sep)
      .some((seg) => seg.startsWith("."))
  ) {
    throw makeInputError(
      "KB targetDir must not contain dot-directory segments under allowedRoot.",
      KB_ENDPOINT,
    );
  }
  return rootReal;
}

function parseKbStateFiles(parsed: Record<string, unknown>): Record<string, string> | undefined {
  if (parsed.schemaVersion === undefined && parsed.files === undefined) return undefined;
  if (parsed.schemaVersion !== KB_STATE_SCHEMA_VERSION) {
    throw makeInputError(
      `KB targetDir ${KB_STATE_FILE} marker has unsupported schemaVersion.`,
      KB_ENDPOINT,
    );
  }
  if (!isRecord(parsed.files)) {
    throw makeInputError(
      `KB targetDir ${KB_STATE_FILE} marker has invalid files manifest.`,
      KB_ENDPOINT,
    );
  }
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [key, val] of Object.entries(parsed.files)) {
    if (typeof val !== "string" || !SHA256_HEX_RE.test(val)) {
      throw makeInputError(
        `KB targetDir ${KB_STATE_FILE} marker has invalid SHA-256 file hash.`,
        KB_ENDPOINT,
      );
    }
    out[key] = val;
  }
  return out;
}

async function readAndValidateKbState(dir: string, signal?: AbortSignal): Promise<KbStateSnapshot> {
  const statePath = path.join(dir, KB_STATE_FILE);
  throwIfAborted(signal);
  let stateBytes: Buffer;
  try {
    stateBytes = await readRegularFileNoFollow(statePath, MAX_KB_STATE_BYTES, signal);
  } catch (err) {
    if (signal?.aborted) throw err;
    if (err instanceof CosmosApiError) throw err;
    throw makeInputError(
      `Non-empty KB targetDir is missing a valid ${KB_STATE_FILE} marker.`,
      KB_ENDPOINT,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(stateBytes.toString("utf8"));
  } catch {
    throw makeInputError(`KB targetDir ${KB_STATE_FILE} marker is not valid JSON.`, KB_ENDPOINT);
  }
  if (!isRecord(parsed) || typeof parsed.version !== "string") {
    throw makeInputError(
      `KB targetDir ${KB_STATE_FILE} marker must be a JSON object with a string version.`,
      KB_ENDPOINT,
    );
  }
  const files = parseKbStateFiles(parsed);
  const rawSha256 = createHash("sha256").update(stateBytes).digest("hex");
  return { files, rawSha256 };
}

async function validateExistingKbDirMarker(dir: string, signal?: AbortSignal): Promise<void> {
  throwIfAborted(signal);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- listing validated non-symlink target directory
  const entries = await readdir(dir);
  if (entries.length === 0) return;
  await readAndValidateKbState(dir, signal);
}

async function readKbStateSnapshot(dir: string, signal?: AbortSignal): Promise<KbStateSnapshot> {
  const stateStat = await lstatIfExists(path.join(dir, KB_STATE_FILE));
  if (!stateStat) return { files: undefined, rawSha256: undefined };
  return readAndValidateKbState(dir, signal);
}

async function resolveKbParentReal(parentDir: string): Promise<string> {
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- inspecting KB targetDir parent without following symlink leaf
    const parentStat = await lstat(parentDir);
    if (!parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
      throw makeInputError("KB targetDir parent must be an existing directory.", KB_ENDPOINT);
    }
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing KB targetDir parent before containment checks
    return await realpath(parentDir);
  } catch (err) {
    if (err instanceof CosmosApiError) throw err;
    throw makeInputError(
      "KB targetDir parent directory does not exist or cannot be resolved.",
      KB_ENDPOINT,
    );
  }
}

/**
 * Validates and resolves a KB sync target directory, rejecting empty/control-char paths,
 * filesystem root, home directory, symlinks, non-directories, and (when `restrictToRoot` is true)
 * paths escaping `allowedRoot`.
 */
export async function validateKbTargetDir(
  targetDir: string,
  options?: { allowedRoot?: string; restrictToRoot?: boolean; signal?: AbortSignal },
): Promise<string> {
  throwIfAborted(options?.signal);
  if (
    typeof targetDir !== "string" ||
    targetDir.trim().length === 0 ||
    SINGLE_LINE_DISALLOWED_RE.test(targetDir)
  ) {
    throw makeInputError(
      "Invalid KB targetDir: must be a non-empty single-line path without control or invisible characters.",
      KB_ENDPOINT,
    );
  }
  const resolved = path.resolve(targetDir);
  const homeResolved = path.resolve(os.homedir());
  const homeReal = (await safeRealpathIfExists(homeResolved)) ?? homeResolved;
  const fsRoot = path.parse(resolved).root;
  if (resolved === fsRoot || resolved === homeResolved || resolved === homeReal) {
    throw makeInputError(
      "Refusing to sync KB directly into filesystem root or home directory.",
      KB_ENDPOINT,
    );
  }
  const rootReal = options?.restrictToRoot
    ? await resolveAndCheckAllowedRoot(resolved, options.allowedRoot)
    : undefined;

  const targetStat = await lstatIfExists(resolved);
  if (targetStat && (targetStat.isSymbolicLink() || !targetStat.isDirectory())) {
    throw makeInputError(
      "KB targetDir must be a real directory (not a symlink or file).",
      KB_ENDPOINT,
    );
  }
  const parentReal = await resolveKbParentReal(path.dirname(resolved));
  const effectiveTarget = path.join(parentReal, path.basename(resolved));
  const effectiveRoot = path.parse(effectiveTarget).root;
  if (
    effectiveTarget === effectiveRoot ||
    effectiveTarget === homeResolved ||
    effectiveTarget === homeReal
  ) {
    throw makeInputError(
      "Refusing to sync KB directly into filesystem root or home directory.",
      KB_ENDPOINT,
    );
  }
  if (rootReal !== undefined) {
    if (!isStrictlyInsideDir(effectiveTarget, rootReal)) {
      throw makeInputError("KB targetDir escapes allowedRoot via symlink.", KB_ENDPOINT);
    }
    if (
      path
        .relative(rootReal, effectiveTarget)
        .split(path.sep)
        .some((seg) => seg.startsWith("."))
    ) {
      throw makeInputError(
        "KB targetDir must not resolve into dot-directory segments under allowedRoot.",
        KB_ENDPOINT,
      );
    }
  }
  if (targetStat) {
    await validateExistingKbDirMarker(effectiveTarget, options?.signal);
  }
  return effectiveTarget;
}

function parseStageOwnerPid(name: string, stagePrefix: string): number | undefined {
  const match = STAGE_OWNER_SUFFIX_RE.exec(name.slice(stagePrefix.length));
  if (!match?.[1]) return undefined;
  const pid = Number(match[1]);
  return Number.isSafeInteger(pid) && pid > 0 ? pid : undefined;
}

async function inspectParentKbArtifacts(
  parentDir: string,
  hash: string,
  signal?: AbortSignal,
): Promise<ParentKbArtifacts> {
  throwIfAborted(signal);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- listing canonicalized parent directory for target-scoped backups/stages
  const names = await readdir(parentDir);
  const matchingBackups: ParentBackupEntry[] = [];
  const matchingStages: ParentStageEntry[] = [];
  const legacyUnscopedDirs: string[] = [];

  const backupPrefix = `.kb-backup-${hash}-`;
  const stagePrefix = `.kb-stage-${hash}-`;
  for (const name of names) {
    const fullPath = path.join(parentDir, name);
    if (name.startsWith(backupPrefix)) {
      const st = await lstatIfExists(fullPath);
      if (st) {
        matchingBackups.push({
          path: fullPath,
          isRealDir: !st.isSymbolicLink() && st.isDirectory(),
        });
      }
      continue;
    }
    if (name.startsWith(stagePrefix)) {
      const pid = parseStageOwnerPid(name, stagePrefix);
      if (pid !== undefined) {
        matchingStages.push({ path: fullPath, pid });
      } else {
        legacyUnscopedDirs.push(fullPath);
      }
      continue;
    }
    if (
      (name.startsWith(".kb-stage-") || name.startsWith(".kb-backup-")) &&
      !SCOPED_KB_DIR_RE.test(name)
    ) {
      legacyUnscopedDirs.push(fullPath);
    }
  }
  matchingBackups.sort((a, b) => a.path.localeCompare(b.path));
  matchingStages.sort((a, b) => a.path.localeCompare(b.path));
  legacyUnscopedDirs.sort();
  return { matchingBackups, matchingStages, legacyUnscopedDirs };
}

async function walkKbDirEntries(
  rootDir: string,
  signal?: AbortSignal,
): Promise<CosmosKbLocalEntry[]> {
  const rootStat = await lstatBigIntIfExists(rootDir);
  if (!rootStat || !rootStat.isDirectory() || rootStat.isSymbolicLink()) return [];

  const entries: CosmosKbLocalEntry[] = [];
  const stack: string[] = [rootDir];
  while (stack.length > 0) {
    throwIfAborted(signal);
    const current = stack.pop();
    if (!current) continue;
    const dirStat = await lstatBigIntIfExists(current);
    if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw makeConflictError(
        `KB target directory changed while scanning "${sanitizeErrorSnippet(current)}".`,
        KB_ENDPOINT,
        true,
      );
    }
    const dirIdentity = formatDirIdentity(dirStat);
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- walking real non-symlink directories under validated KB root
    const names = await readdir(current);
    for (const name of names) {
      throwIfAborted(signal);
      const fullPath = path.join(current, name);
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- inspecting entry under validated KB root without following symlinks
      const entryStat = await lstat(fullPath, { bigint: true });
      if (!entryStat.isSymbolicLink() && entryStat.isDirectory()) {
        stack.push(fullPath);
        continue;
      }
      const rel = path.relative(rootDir, fullPath).split(path.sep).join("/");
      if (rel === KB_STATE_FILE) continue;
      if (entryStat.isSymbolicLink()) {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- reading symlink target text without following symlink
        const linkTarget = await readlink(fullPath);
        entries.push({
          path: rel,
          kind: "symlink",
          linkTarget,
          identity: `${entryStat.dev}:${entryStat.ino}:${entryStat.ctimeNs}`,
        });
        continue;
      }
      if (entryStat.isFile()) {
        entries.push({ path: rel, kind: "file", sha256: await hashRegularFile(fullPath, signal) });
        continue;
      }
      throw makeInputError(
        `KB target contains unsupported special file "${sanitizeErrorSnippet(rel) || "(hidden)"}".`,
        KB_ENDPOINT,
      );
    }
    await assertDirIdentity(
      current,
      dirIdentity,
      `KB target directory changed while scanning "${sanitizeErrorSnippet(current)}".`,
    );
  }
  return entries;
}

async function assertValidRestoreBackup(
  entry: ParentBackupEntry,
  parentReal: string,
  signal?: AbortSignal,
): Promise<void> {
  if (!entry.isRealDir || !isStrictlyInsideDir(entry.path, parentReal)) {
    throw makeInputError(
      `KB restore backup "${sanitizeErrorSnippet(entry.path)}" is not a valid directory inside the target parent.`,
      KB_ENDPOINT,
    );
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing verified non-symlink backup directory
  const backupReal = await realpath(entry.path);
  if (!isStrictlyInsideDir(backupReal, parentReal)) {
    throw makeInputError(
      `KB restore backup "${sanitizeErrorSnippet(entry.path)}" escapes target parent directory.`,
      KB_ENDPOINT,
    );
  }
  await validateExistingKbDirMarker(backupReal, signal);
}

function buildIncomingLiveMap(snapshot: CosmosKbSnapshot): Map<string, string> {
  const incomingLive = new Map<string, string>();
  for (const file of snapshot.files) {
    if (!file.deleted)
      incomingLive.set(file.path, createHash("sha256").update(file.content).digest("hex"));
  }
  return incomingLive;
}

function computeApprovalDigest(params: {
  sourceExists: boolean;
  stateSha256: string | undefined;
  localEntries: readonly CosmosKbLocalEntry[];
  incomingLive: ReadonlyMap<string, string>;
}): string {
  const sortedLocal = [...params.localEntries].sort((a, b) => a.path.localeCompare(b.path));
  const sortedIncoming = [...params.incomingLive.entries()].sort(([a], [b]) => a.localeCompare(b));
  const payload = JSON.stringify({
    sourceExists: params.sourceExists,
    stateSha256: params.stateSha256 ?? "missing",
    localEntries: sortedLocal.map((entry) =>
      entry.kind === "file"
        ? { path: entry.path, kind: "file", sha256: entry.sha256 }
        : {
            path: entry.path,
            kind: "symlink",
            linkTarget: entry.linkTarget,
            identity: entry.identity,
          },
    ),
    incoming: sortedIncoming,
  });
  return createHash("sha256").update(payload).digest("hex");
}

async function classifyLocalDiffs(
  inspectDir: string,
  snapshot: CosmosKbSnapshot,
  signal?: AbortSignal,
): Promise<{
  removals: CosmosKbLocalEntry[];
  modified: CosmosKbLocalEntry[];
  approvalDigest: string;
}> {
  const state = await readKbStateSnapshot(inspectDir, signal);
  const incomingLive = buildIncomingLiveMap(snapshot);
  const localEntries = await walkKbDirEntries(inspectDir, signal);
  const removals: CosmosKbLocalEntry[] = [];
  const modified: CosmosKbLocalEntry[] = [];

  for (const entry of localEntries) {
    const incomingHash = incomingLive.get(entry.path);
    if (incomingHash === undefined) {
      removals.push(entry);
      continue;
    }
    if (entry.kind === "symlink") {
      modified.push(entry);
      continue;
    }
    const stored = state.files?.[entry.path];
    const isModified =
      stored !== undefined ? entry.sha256 !== stored : entry.sha256 !== incomingHash;
    if (isModified) modified.push(entry);
  }
  removals.sort((a, b) => a.path.localeCompare(b.path));
  modified.sort((a, b) => a.path.localeCompare(b.path));
  const approvalDigest = computeApprovalDigest({
    sourceExists: true,
    stateSha256: state.rawSha256,
    localEntries,
    incomingLive,
  });
  return { removals, modified, approvalDigest };
}

function makeMissingSourcePlan(
  snapshot: CosmosKbSnapshot,
  legacyUnscopedDirs: string[],
): CosmosKbLocalPlan {
  return {
    removals: [],
    modified: [],
    approvalDigest: computeApprovalDigest({
      sourceExists: false,
      stateSha256: undefined,
      localEntries: [],
      incomingLive: buildIncomingLiveMap(snapshot),
    }),
    leftoverBackups: [],
    legacyUnscopedDirs,
  };
}

/**
 * Computes the local diff and digest-bound approval plan for syncing `snapshot` into `targetDir`,
 * inspecting any matching backup directory when `targetDir` is absent.
 * Throws a conflict error if multiple matching backups exist for a missing target.
 */
export async function planKbLocalChanges(
  targetDir: string,
  snapshot: CosmosKbSnapshot,
  opts?: { signal?: AbortSignal },
): Promise<CosmosKbLocalPlan> {
  throwIfAborted(opts?.signal);
  const resolved = path.resolve(targetDir);
  const parentReal = await safeRealpathIfExists(path.dirname(resolved));
  if (!parentReal) return makeMissingSourcePlan(snapshot, []);
  const effectiveTarget = path.join(parentReal, path.basename(resolved));
  const hash = shortHash(effectiveTarget);
  const artifacts = await inspectParentKbArtifacts(parentReal, hash, opts?.signal);
  const targetStat = await lstatIfExists(effectiveTarget);

  if (!targetStat) {
    if (artifacts.matchingBackups.length > 1) {
      const names = artifacts.matchingBackups.map((b) => sanitizeErrorSnippet(b.path)).join(", ");
      throw makeConflictError(
        `KB target is missing and multiple matching backups exist: ${names}.`,
        KB_ENDPOINT,
        true,
      );
    }
    const sole = artifacts.matchingBackups[0];
    if (!sole) return makeMissingSourcePlan(snapshot, artifacts.legacyUnscopedDirs);
    await assertValidRestoreBackup(sole, parentReal, opts?.signal);
    const { removals, modified, approvalDigest } = await classifyLocalDiffs(
      sole.path,
      snapshot,
      opts?.signal,
    );
    return {
      removals,
      modified,
      approvalDigest,
      restoreBackupPath: sole.path,
      leftoverBackups: [],
      legacyUnscopedDirs: artifacts.legacyUnscopedDirs,
    };
  }

  if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
    throw makeInputError(
      "KB targetDir must be a real directory (not a symlink or file).",
      KB_ENDPOINT,
    );
  }
  const { removals, modified, approvalDigest } = await classifyLocalDiffs(
    effectiveTarget,
    snapshot,
    opts?.signal,
  );
  return {
    removals,
    modified,
    approvalDigest,
    leftoverBackups: artifacts.matchingBackups.map((b) => b.path),
    legacyUnscopedDirs: artifacts.legacyUnscopedDirs,
  };
}

function isPidProvablyDead(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return isErrnoCode(err, "ESRCH");
  }
}

async function readLockMeta(
  lockPath: string,
  signal?: AbortSignal,
): Promise<KbLockMeta | undefined> {
  try {
    const raw = (await readRegularFileNoFollow(lockPath, MAX_LOCK_FILE_BYTES, signal)).toString(
      "utf8",
    );
    const parsed: unknown = JSON.parse(raw);
    if (
      !isRecord(parsed) ||
      typeof parsed.pid !== "number" ||
      typeof parsed.host !== "string" ||
      typeof parsed.nonce !== "string" ||
      typeof parsed.createdAt !== "string"
    ) {
      return undefined;
    }
    return {
      pid: parsed.pid,
      host: parsed.host,
      nonce: parsed.nonce,
      createdAt: parsed.createdAt,
    };
  } catch (err) {
    if (signal?.aborted) throw err;
    return undefined;
  }
}

async function releaseLockFile(lockPath: string, nonce: string): Promise<void> {
  const current = await readLockMeta(lockPath);
  if (current?.nonce !== nonce) return;
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- releasing only our own verified lock file by nonce match
  await unlink(lockPath).catch(() => {});
}

async function acquireLockFile(
  lockPath: string,
  meta: KbLockMeta,
  signal?: AbortSignal,
  depth = 0,
): Promise<void> {
  throwIfAborted(signal);
  if (depth > MAX_LOCK_CLAIM_DEPTH) {
    throw makeConflictError(
      `KB sync lock claim depth exceeded at "${lockPath}". Remove stale lock files only if no sync is running.`,
      KB_ENDPOINT,
      true,
    );
  }
  const encoded = Buffer.from(JSON.stringify(meta), "utf8");
  if (encoded.byteLength > MAX_LOCK_FILE_BYTES) {
    throw makeInputError(
      `KB sync lock metadata exceeds ${MAX_LOCK_FILE_BYTES} bytes.`,
      KB_ENDPOINT,
    );
  }
  try {
    await writeExclusiveFile(lockPath, encoded, signal);
    return;
  } catch (err) {
    if (!isErrnoCode(err, "EEXIST")) throw err;
  }
  const dead = await readLockMeta(lockPath, signal);
  if (!dead || dead.host !== meta.host || !isPidProvablyDead(dead.pid)) {
    throw makeConflictError(
      `KB sync locked by "${lockPath}". Remove it only if no sync is running.`,
      KB_ENDPOINT,
      true,
    );
  }
  const claimPath = `${lockPath}.claim-${shortHash(dead.nonce)}`;
  await acquireLockFile(claimPath, meta, signal, depth + 1);
  try {
    const current = await readLockMeta(lockPath, signal);
    if (!current || current.nonce !== dead.nonce) {
      throw makeConflictError(
        `KB sync lock takeover raced at "${lockPath}"; retry once the active sync finishes.`,
        KB_ENDPOINT,
        true,
      );
    }
    const tempPath = `${lockPath}.takeover-${meta.nonce}`;
    await writeExclusiveFile(tempPath, encoded, signal);
    try {
      throwIfAborted(signal);
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- atomically replacing verified dead lock file under claim lock
      await rename(tempPath, lockPath);
    } catch (err) {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- cleaning up our own lock takeover temp file
      await unlink(tempPath).catch(() => {});
      throw err;
    }
    const winner = await readLockMeta(lockPath);
    if (!winner || winner.nonce !== meta.nonce) {
      throw makeConflictError(
        `KB sync lock takeover raced at "${lockPath}"; retry once the active sync finishes.`,
        KB_ENDPOINT,
        true,
      );
    }
    if (signal?.aborted) {
      await releaseLockFile(lockPath, meta.nonce);
      throwIfAborted(signal);
    }
  } finally {
    await releaseLockFile(claimPath, meta.nonce);
  }
}

async function acquireKbLock(
  resolvedTarget: string,
  hash: string,
  signal?: AbortSignal,
): Promise<AcquiredKbLock> {
  const lockPath = path.join(path.dirname(resolvedTarget), `.kb-lock-${hash}`);
  const meta: KbLockMeta = {
    pid: process.pid,
    host: os.hostname(),
    nonce: randomUUID(),
    createdAt: new Date().toISOString(),
  };
  await acquireLockFile(lockPath, meta, signal);
  return { lockPath, nonce: meta.nonce };
}

async function sweepAbandonedStages(
  parentReal: string,
  hash: string,
  signal?: AbortSignal,
): Promise<void> {
  const artifacts = await inspectParentKbArtifacts(parentReal, hash, signal);
  for (const stage of artifacts.matchingStages) {
    throwIfAborted(signal);
    if (!isStrictlyInsideDir(stage.path, parentReal)) continue;
    if (!isPidProvablyDead(stage.pid)) continue;
    const st = await lstatIfExists(stage.path);
    if (!st || st.isSymbolicLink() || !st.isDirectory()) continue;
    await rm(stage.path, { recursive: true, force: true });
  }
}

function collectValidNonDeletedEntries(snapshot: CosmosKbSnapshot): {
  nonDeleted: CosmosKbFileEntry[];
  totalBytes: number;
} {
  const nonDeleted: CosmosKbFileEntry[] = [];
  const seen = new Set<string>();
  const seenLiveLower = new Set<string>();
  let totalBytes = 0;
  for (const entry of snapshot.files) {
    assertStructuralVfsPath(entry.path, KB_ENDPOINT);
    const validPath = entry.path;
    const displayPath = sanitizeErrorSnippet(validPath) || "(hidden)";
    if (seen.has(validPath)) {
      throw makeInputError(`Duplicate KB snapshot path "${displayPath}".`, KB_ENDPOINT);
    }
    seen.add(validPath);
    if (entry.deleted === true) continue;
    assertSafeKbSyncRelativePath(validPath, `"${displayPath}"`, KB_ENDPOINT, "input");
    const lower = validPath.toLowerCase();
    if (seenLiveLower.has(lower)) {
      throw makeInputError(
        `Case-fold KB snapshot path collision for "${displayPath}".`,
        KB_ENDPOINT,
      );
    }
    seenLiveLower.add(lower);
    if (nonDeleted.length >= MAX_KB_SYNC_FILES) {
      throw makeInputError(
        `KB snapshot exceeds MAX_KB_SYNC_FILES (${MAX_KB_SYNC_FILES}).`,
        KB_ENDPOINT,
      );
    }
    if (entry.content.byteLength > MAX_KB_SYNC_TOTAL_BYTES - totalBytes) {
      throw makeInputError(
        `KB snapshot exceeds MAX_KB_SYNC_TOTAL_BYTES (${MAX_KB_SYNC_TOTAL_BYTES}).`,
        KB_ENDPOINT,
      );
    }
    totalBytes += entry.content.byteLength;
    nonDeleted.push(entry);
  }
  return { nonDeleted, totalBytes };
}

function assertApprovedPlanMatches(
  current: CosmosKbLocalPlan,
  approved: CosmosKbLocalPlan,
  expectedRestoreBackupPath: string | undefined,
): void {
  if (current.restoreBackupPath !== expectedRestoreBackupPath) {
    throw makeConflictError(
      "KB sync aborted: backup restore target changed since approval.",
      KB_ENDPOINT,
      true,
    );
  }
  if (current.approvalDigest !== approved.approvalDigest) {
    throw makeConflictError(
      "KB sync aborted: local files or approval baseline changed since approval.",
      KB_ENDPOINT,
      true,
    );
  }
}

async function restoreApprovedBackup(
  backupPath: string,
  resolvedTarget: string,
  parentReal: string,
  signal?: AbortSignal,
): Promise<void> {
  const st = await lstatBigIntIfExists(backupPath);
  if (!st || st.isSymbolicLink() || !st.isDirectory()) {
    throw makeConflictError(
      `KB sync aborted: approved restore backup "${sanitizeErrorSnippet(backupPath)}" is missing or not a directory.`,
      KB_ENDPOINT,
      true,
    );
  }
  const backupIdentity = formatDirIdentity(st);
  await assertValidRestoreBackup({ path: backupPath, isRealDir: true }, parentReal, signal);
  await assertDirIdentity(
    backupPath,
    backupIdentity,
    "KB sync aborted: approved restore backup changed during validation.",
  );
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- restoring identity-verified non-symlink sole backup under lock
  await rename(backupPath, resolvedTarget);
  const restored = await lstatBigIntIfExists(resolvedTarget);
  if (
    !restored ||
    restored.isSymbolicLink() ||
    !restored.isDirectory() ||
    formatDirIdentity(restored) !== backupIdentity
  ) {
    throw makeConflictError(
      `KB sync aborted: restored target "${sanitizeErrorSnippet(resolvedTarget)}" identity mismatch.`,
      KB_ENDPOINT,
    );
  }
}

async function stageSnapshotFiles(
  stagingDir: string,
  stageIdentity: string,
  nonDeleted: readonly CosmosKbFileEntry[],
  snapshotVersion: string,
  totalBytes: number,
  signal?: AbortSignal,
): Promise<number> {
  await assertDirIdentity(
    stagingDir,
    stageIdentity,
    "KB sync aborted: staging directory identity changed before staging.",
  );
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing newly created sibling staging directory
  const stagingReal = await realpath(stagingDir);
  if (stagingReal !== stagingDir) {
    throw makeConflictError(
      "KB sync aborted: staging directory resolved to an unexpected path.",
      KB_ENDPOINT,
      true,
    );
  }
  const fileHashes: Record<string, string> = Object.create(null) as Record<string, string>;
  let filesWritten = 0;

  for (const entry of nonDeleted) {
    throwIfAborted(signal);
    await assertDirIdentity(
      stagingDir,
      stageIdentity,
      "KB sync aborted: staging directory identity changed during staging.",
    );
    const destPath = path.join(stagingReal, ...entry.path.split("/"));
    const destParent = path.dirname(destPath);
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- creating validated relative subpath inside stagingReal
    await mkdir(destParent, { recursive: true, mode: 0o700 });
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing staging parent before isStrictlyInsideDir check
    const destParentReal = await realpath(destParent);
    if (destParentReal !== stagingReal && !isStrictlyInsideDir(destParentReal, stagingReal)) {
      throw makeInputError(
        `KB staging path escaped staging directory for "${sanitizeErrorSnippet(entry.path) || "(hidden)"}".`,
        KB_ENDPOINT,
      );
    }
    await assertDirIdentity(
      stagingDir,
      stageIdentity,
      "KB sync aborted: staging directory identity changed during staging.",
    );
    await writeExclusiveFile(
      path.join(destParentReal, path.basename(destPath)),
      entry.content,
      signal,
    );
    fileHashes[entry.path] = createHash("sha256").update(entry.content).digest("hex");
    filesWritten += 1;
  }

  throwIfAborted(signal);
  const stateJson = JSON.stringify({
    schemaVersion: KB_STATE_SCHEMA_VERSION,
    version: snapshotVersion,
    fileCount: filesWritten,
    totalBytes,
    syncedAt: new Date().toISOString(),
    files: fileHashes,
  });
  const stateBytes = Buffer.from(stateJson, "utf8");
  if (stateBytes.byteLength > MAX_KB_STATE_BYTES) {
    throw makeInputError(
      `KB ${KB_STATE_FILE} marker exceeds ${MAX_KB_STATE_BYTES} bytes.`,
      KB_ENDPOINT,
    );
  }
  await assertDirIdentity(
    stagingDir,
    stageIdentity,
    "KB sync aborted: staging directory identity changed before writing state marker.",
  );
  await writeExclusiveFile(path.join(stagingReal, KB_STATE_FILE), stateBytes, signal);
  return filesWritten;
}

async function cleanupBackupIfUnchanged(
  backupDir: string,
  targetIdentity: string,
  preSwapDigest: string,
  snapshot: CosmosKbSnapshot,
): Promise<string | undefined> {
  try {
    if (!(await isDirIdentityMatch(backupDir, targetIdentity))) {
      return `KB sync committed, but backup directory "${backupDir}" identity changed and was preserved.`;
    }
    const { approvalDigest } = await classifyLocalDiffs(backupDir, snapshot);
    if (approvalDigest !== preSwapDigest) {
      return `KB sync committed, but backup directory "${backupDir}" changed during swap and was preserved.`;
    }
    if (!(await isDirIdentityMatch(backupDir, targetIdentity))) {
      return `KB sync committed, but backup directory "${backupDir}" identity changed and was preserved.`;
    }
  } catch {
    return `KB sync committed, but backup directory "${backupDir}" could not be re-verified and was preserved.`;
  }
  try {
    await rm(backupDir, { recursive: true, force: true });
    return undefined;
  } catch {
    return `KB sync committed, but failed to remove own backup directory "${backupDir}".`;
  }
}

async function swapStagingIntoTarget(params: {
  resolvedTarget: string;
  stagingDir: string;
  backupDir: string;
  stageIdentity: string;
  targetIdentity: string | undefined;
  preSwapDigest: string;
  snapshot: CosmosKbSnapshot;
}): Promise<string | undefined> {
  const {
    resolvedTarget,
    stagingDir,
    backupDir,
    stageIdentity,
    targetIdentity,
    preSwapDigest,
    snapshot,
  } = params;
  if (targetIdentity === undefined) {
    await assertDirIdentity(
      stagingDir,
      stageIdentity,
      "KB sync aborted: staging directory identity changed before promotion.",
    );
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- promoting identity-verified stagingDir into new targetDir
    await rename(stagingDir, resolvedTarget);
    const promoted = await lstatBigIntIfExists(resolvedTarget);
    if (
      !promoted ||
      promoted.isSymbolicLink() ||
      !promoted.isDirectory() ||
      formatDirIdentity(promoted) !== stageIdentity
    ) {
      throw makeConflictError(
        `KB sync promotion identity mismatch at "${resolvedTarget}".`,
        KB_ENDPOINT,
      );
    }
    return undefined;
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- moving validated targetDir to unique sibling backup dir for atomic swap
  await rename(resolvedTarget, backupDir);
  try {
    await assertDirIdentity(
      backupDir,
      targetIdentity,
      "KB sync aborted: backup directory identity mismatch after moving target aside.",
    );
    await assertDirIdentity(
      stagingDir,
      stageIdentity,
      "KB sync aborted: staging directory identity changed before promotion.",
    );
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- promoting identity-verified stagingDir into targetDir
    await rename(stagingDir, resolvedTarget);
  } catch (swapErr) {
    let rollbackOk = false;
    try {
      const backupSt = await lstatBigIntIfExists(backupDir);
      if (
        backupSt &&
        !backupSt.isSymbolicLink() &&
        backupSt.isDirectory() &&
        formatDirIdentity(backupSt) === targetIdentity
      ) {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- rolling back identity-verified backupDir after failed swap
        await rename(backupDir, resolvedTarget);
        rollbackOk = true;
      }
    } catch {
      rollbackOk = false;
    }
    if (!rollbackOk) {
      throw new Error(
        `KB swap failed and rollback failed; previous contents remain in backup directory "${backupDir}".`,
        { cause: swapErr },
      );
    }
    throw swapErr;
  }
  const promoted = await lstatBigIntIfExists(resolvedTarget);
  if (
    !promoted ||
    promoted.isSymbolicLink() ||
    !promoted.isDirectory() ||
    formatDirIdentity(promoted) !== stageIdentity
  ) {
    throw makeConflictError(
      `KB sync promotion identity mismatch at "${resolvedTarget}"; previous contents remain in backup directory "${backupDir}".`,
      KB_ENDPOINT,
    );
  }
  return cleanupBackupIfUnchanged(backupDir, targetIdentity, preSwapDigest, snapshot);
}

async function verifyApprovedUnderLock(
  params: ApplyKbSnapshotParams,
  resolvedTarget: string,
  expectedRestoreBackupPath: string | undefined,
): Promise<CosmosKbLocalPlan> {
  const revalidated = await validateKbTargetDir(params.targetDir, {
    allowedRoot: params.allowedRoot,
    restrictToRoot: params.restrictToRoot,
    signal: params.signal,
  });
  if (revalidated !== resolvedTarget) {
    throw makeConflictError(
      "KB targetDir changed since approval; re-run sync to re-approve the new target.",
      KB_ENDPOINT,
      true,
    );
  }
  const current = await planKbLocalChanges(resolvedTarget, params.snapshot, {
    signal: params.signal,
  });
  assertApprovedPlanMatches(current, params.approvedPlan, expectedRestoreBackupPath);
  return current;
}

async function stageAndSwapLocked(opts: {
  params: ApplyKbSnapshotParams;
  resolvedTarget: string;
  parentReal: string;
  hash: string;
  lockNonce: string;
  nonDeleted: readonly CosmosKbFileEntry[];
  totalBytes: number;
  targetExists: boolean;
}): Promise<{ filesWritten: number; localFilesRemoved: number; backupCleanupWarning?: string }> {
  const {
    params,
    resolvedTarget,
    parentReal,
    hash,
    lockNonce,
    nonDeleted,
    totalBytes,
    targetExists,
  } = opts;
  const signal = params.signal;
  const runId = `${process.pid}-${lockNonce}`;
  const stagingDir = path.join(parentReal, `.kb-stage-${hash}-${runId}`);
  const backupDir = path.join(parentReal, `.kb-backup-${hash}-${runId}`);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- creating unique owner-tagged sibling staging dir under validated parentReal
  await mkdir(stagingDir, { mode: 0o700 });
  const stageStat = await lstatBigIntIfExists(stagingDir);
  if (!stageStat || stageStat.isSymbolicLink() || !stageStat.isDirectory()) {
    throw makeConflictError(
      "KB staging directory could not be verified after creation.",
      KB_ENDPOINT,
      true,
    );
  }
  const stageIdentity = formatDirIdentity(stageStat);

  try {
    const filesWritten = await stageSnapshotFiles(
      stagingDir,
      stageIdentity,
      nonDeleted,
      params.snapshot.version,
      totalBytes,
      signal,
    );
    throwIfAborted(signal);
    const targetStat = await lstatBigIntIfExists(resolvedTarget);
    if ((targetStat !== undefined) !== targetExists) {
      throw makeConflictError(
        "KB targetDir state changed during staging; re-run sync.",
        KB_ENDPOINT,
        true,
      );
    }
    if (targetStat && (targetStat.isSymbolicLink() || !targetStat.isDirectory())) {
      throw makeConflictError(
        "KB targetDir is no longer a real directory; re-run sync.",
        KB_ENDPOINT,
        true,
      );
    }
    const targetIdentity = targetStat ? formatDirIdentity(targetStat) : undefined;
    const preSwapPlan = await verifyApprovedUnderLock(params, resolvedTarget, undefined);
    if (targetIdentity !== undefined) {
      await assertDirIdentity(
        resolvedTarget,
        targetIdentity,
        "KB targetDir identity changed during final check.",
      );
    } else if ((await lstatBigIntIfExists(resolvedTarget)) !== undefined) {
      throw makeConflictError(
        "KB targetDir appeared during final check; re-run sync.",
        KB_ENDPOINT,
        true,
      );
    }
    throwIfAborted(signal);
    const backupCleanupWarning = await swapStagingIntoTarget({
      resolvedTarget,
      stagingDir,
      backupDir,
      stageIdentity,
      targetIdentity,
      preSwapDigest: preSwapPlan.approvalDigest,
      snapshot: params.snapshot,
    });
    return { filesWritten, localFilesRemoved: preSwapPlan.removals.length, backupCleanupWarning };
  } catch (err) {
    const st = await lstatBigIntIfExists(stagingDir);
    if (st && !st.isSymbolicLink() && st.isDirectory() && formatDirIdentity(st) === stageIdentity) {
      await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
    }
    throw err;
  }
}

/**
 * Applies a previously approved KB snapshot to `targetDir` under a recursive sync lock.
 * Verifies the target path, snapshot non-empty invariant, and approval digest under the lock
 * before staging and swapping; leaves the local copy unchanged if the remote snapshot is empty.
 */
export async function applyKbSnapshotToDir(
  params: ApplyKbSnapshotParams,
): Promise<CosmosKbLocalSyncResult> {
  const signal = params.signal;
  throwIfAborted(signal);
  const resolvedTarget = await validateKbTargetDir(params.targetDir, {
    allowedRoot: params.allowedRoot,
    restrictToRoot: params.restrictToRoot,
    signal,
  });
  if (resolvedTarget !== params.targetDir) {
    throw makeConflictError(
      "KB targetDir changed since approval; re-run sync to re-approve the new target.",
      KB_ENDPOINT,
      true,
    );
  }
  const { nonDeleted, totalBytes } = collectValidNonDeletedEntries(params.snapshot);
  if (params.snapshot.nonDeletedCount === 0 || nonDeleted.length === 0) {
    return {
      published: false,
      reason: "remote snapshot has no files; local copy left unchanged",
      filesWritten: 0,
      localFilesRemoved: 0,
    };
  }
  const parentReal = await resolveKbParentReal(path.dirname(resolvedTarget));
  const hash = shortHash(resolvedTarget);
  const lock = await acquireKbLock(resolvedTarget, hash, signal);

  try {
    const initialPlan = await verifyApprovedUnderLock(
      params,
      resolvedTarget,
      params.approvedPlan.restoreBackupPath,
    );
    await sweepAbandonedStages(parentReal, hash, signal);

    let restoredFromBackupPath: string | undefined;
    let targetExists = (await lstatBigIntIfExists(resolvedTarget)) !== undefined;
    if (!targetExists && initialPlan.restoreBackupPath !== undefined) {
      await restoreApprovedBackup(
        initialPlan.restoreBackupPath,
        resolvedTarget,
        parentReal,
        signal,
      );
      restoredFromBackupPath = initialPlan.restoreBackupPath;
      targetExists = true;
    }

    const { filesWritten, localFilesRemoved, backupCleanupWarning } = await stageAndSwapLocked({
      params,
      resolvedTarget,
      parentReal,
      hash,
      lockNonce: lock.nonce,
      nonDeleted,
      totalBytes,
      targetExists,
    });

    return {
      published: true,
      version: params.snapshot.version,
      targetDir: resolvedTarget,
      filesWritten,
      localFilesRemoved,
      ...(restoredFromBackupPath !== undefined ? { restoredFromBackupPath } : {}),
      ...(backupCleanupWarning !== undefined ? { backupCleanupWarning } : {}),
    };
  } finally {
    await releaseLockFile(lock.lockPath, lock.nonce);
  }
}
