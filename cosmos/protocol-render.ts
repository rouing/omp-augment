/**
 * @module cosmos/protocol-render
 * Read-only resource renderer for the `cosmos://` internal URL protocol.
 * Dispatches parsed {@link CosmosProtocolTarget} values across all 16 top-level collections
 * (17 read domains) through `cosmos/client/*.ts` read functions only, enforcing
 * `scrub -> project -> clip (64,000 chars) -> untrusted frame` on every remote output.
 * Transport, abort, and parse errors propagate unmapped to `CosmosProtocolHandler`.
 */

import {
  CosmosApiError,
  MAX_REDACT_DEPTH,
  isRedactedOutputKey,
  redactCosmosSecretObject,
  redactSecretLeaves,
  scrubSecretStrings,
  sliceSafeUtf16,
} from "./client-core.ts";
import { getAgent, getMessages, listAgents, listWorkerSessions } from "./client/agents.ts";
import {
  getWebhook,
  getWorkflow,
  listIntegrations,
  listWebhooks,
  listWorkflows,
} from "./client/automation.ts";
import {
  getEnvironment,
  listBaseImageBuilds,
  listBaseImageVersions,
  listCloudEnvironments,
  listPoolDaemons,
  listTunnels,
  type CosmosEnvironmentRef,
} from "./client/env.ts";
import { getExpert, getExpertVersion, listExperts, listExpertVersions } from "./client/experts.ts";
import {
  getPrivateNetwork,
  isNetworkRedactedKey,
  listPrivateNetworkActivity,
  listPrivateNetworkReplicas,
  listPrivateNetworkRoutes,
  listPrivateNetworks,
} from "./client/networks.ts";
import {
  getProject,
  listGroupMembers,
  listGroups,
  listProjects,
  listSpaces,
} from "./client/org.ts";
import {
  getResident,
  getResidentVersion,
  listResidents,
  listResidentSessions,
  listResidentVersions,
} from "./client/residents.ts";
import {
  getEventSource,
  getSkill,
  listEvents,
  listEventSources,
  listSkills,
} from "./client/skills-triggers.ts";
import {
  fetchKbSyncPreview,
  fetchVfsChanges,
  fetchVfsContent,
  getKbManifest,
  listVfsComments,
  listVfsFileVersions,
  readVfsFileVersion,
  resolveVfsFileIdentity,
} from "./client/vfs-kb.ts";
import {
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_EVENT_FOOTER,
  UNTRUSTED_EVENT_HEADER,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_GROUP_LABEL,
  UNTRUSTED_INTEGRATION_LABEL,
  UNTRUSTED_KB_PREVIEW_FOOTER,
  UNTRUSTED_KB_PREVIEW_HEADER,
  UNTRUSTED_NETWORK_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  UNTRUSTED_RESIDENT_LABEL,
  UNTRUSTED_RESIDENT_VERSION_LABEL,
  UNTRUSTED_SKILL_FOOTER,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_SPACE_LABEL,
  UNTRUSTED_TRANSCRIPT_FOOTER,
  UNTRUSTED_TRANSCRIPT_HEADER,
  UNTRUSTED_TRIGGER_FOOTER,
  UNTRUSTED_TRIGGER_HEADER,
  UNTRUSTED_TUNNEL_LABEL,
  UNTRUSTED_VFS_COMMENTS_FOOTER,
  UNTRUSTED_VFS_COMMENTS_HEADER,
  UNTRUSTED_VFS_TEXT_FOOTER,
  UNTRUSTED_VFS_TEXT_HEADER,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  formatSessionTranscript,
  formatUntrustedVfsComments,
  formatUntrustedVfsText,
  neutralizeUntrustedMarkers,
} from "./format.ts";
import {
  CosmosProtocolError,
  type CosmosDirEntry,
  type CosmosDirFileType,
} from "./protocol-contract.ts";
import type { CosmosProtocolAuthSnapshot, CosmosProtocolScopedCache } from "./protocol-owner.ts";
import {
  COSMOS_PROTOCOL_COLLECTIONS,
  parseCosmosProtocolHref,
  type CosmosProtocolTarget,
} from "./protocol-uri.ts";
import {
  buildProjectDetailPayload,
  renderSkillDetailPayload,
  summarizeBaseImage,
  summarizeBaseImageBuild,
  summarizeBaseImageVersion,
  summarizeDaemonPool,
  summarizeEvent,
  summarizeExpertVersion,
  summarizeFederationRule,
  summarizeGroup,
  summarizeGroupMember,
  summarizeIntegration,
  summarizeNetworkActivity,
  summarizeNetworkCa,
  summarizeNetworkReplica,
  summarizeNetworkRoute,
  summarizePrincipal,
  summarizePrivateNetwork,
  summarizeProject,
  summarizeResidentVersion,
  summarizeTunnel,
  summarizeWebhook,
  summarizeWorkflow,
} from "./read-projections.ts";
import type { CosmosSettings } from "./settings.ts";
import {
  cleanId,
  cleanMetadata,
  cleanNextPageTokenField,
  detailExpert,
  neutralizeText,
  summarizeEnvironment,
  summarizeEventSource,
  summarizeExpert,
  summarizePoolDaemon,
  summarizeResident,
  summarizeSession,
  summarizeSkillForAutomation,
  summarizeSpace,
} from "./tools-shared.ts";
import { isRecord } from "./types/core.ts";
import {
  MAX_VFS_LLM_READ_CHARS,
  type CosmosKbManifest,
  type CosmosKbPreview,
  type CosmosKbPreviewEntry,
  type CosmosVfsChange,
  type CosmosVfsCommentEvent,
} from "./types/vfs-kb.ts";
import type { CosmosCloudEnvironment, CosmosGroup } from "./types.ts";

/** Hard ceiling in characters for any rendered `cosmos://` document. */
export const MAX_PROTOCOL_RESOURCE_CHARS = 64_000;

const MAX_ONE_PAGE_LIST_LIMIT = 50;
const KB_INDEX_CACHE_KEY = "kb:index";
const GROUP_LIST_CACHE_KEY = "groups:list";
const TRUNCATION_MARKER = "\n[... truncated to fit 64000-character cosmos:// limit]";

const SELECTOR_WORD_TAIL_RE = /:(?:raw|conflicts|img|-\d+[-+]\d+)$/i;
const SELECTOR_LIST_START_RE = /:(?:L?\d+(?:\.\.|-|)|L?\d+(?:\.\.|[-+])L?\d+|-\d+)(?::raw)?$/i;
const SELECTOR_LIST_ITEM_RE =
  /^(?:raw:)?(?:L?\d+(?:\.\.|-|)|L?\d+(?:\.\.|[-+])L?\d+|-\d+)(?::raw)?$/i;

const INDEX_DOC_COLLECTIONS: Readonly<Record<string, true>> = {
  events: true,
  integrations: true,
  spaces: true,
};

const ROOT_STATIC_ENTRIES: readonly CosmosDirEntry[] = Object.freeze(
  [...COSMOS_PROTOCOL_COLLECTIONS]
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((name) => {
      const fileType: CosmosDirFileType = INDEX_DOC_COLLECTIONS[name] ? "file" : "dir";
      return { name, fileType };
    }),
);

const VFS_ROOT_STATIC_ENTRIES: readonly CosmosDirEntry[] = Object.freeze([
  { name: "org", fileType: "dir" },
  { name: "space", fileType: "dir" },
  { name: "user", fileType: "dir" },
]);

/** Inputs required to render or list a remote `cosmos://` target. */
export interface CosmosRenderContext {
  readonly snapshot: CosmosProtocolAuthSnapshot;
  readonly settings: CosmosSettings;
  readonly indexCache: CosmosProtocolScopedCache<unknown>;
  readonly signal: AbortSignal;
}

/** Fully scrubbed, projected, clipped, and untrusted-framed `cosmos://` document. */
export interface CosmosRenderedDocument {
  readonly content: string;
  readonly contentType: "text/markdown" | "text/plain" | "application/json";
  readonly isDirectory: boolean;
}

interface VfsIndex {
  readonly kind: "vfs_index";
  readonly liveFiles: ReadonlyMap<string, CosmosVfsChange>;
  readonly deletedPaths: ReadonlySet<string>;
}

interface KbIndex {
  readonly kind: "kb_index";
  readonly manifest: CosmosKbManifest;
  readonly liveFiles: ReadonlyMap<string, CosmosKbPreviewEntry>;
  readonly deletedPaths: ReadonlySet<string>;
}

interface GroupListIndex {
  readonly kind: "group_list";
  readonly groups: readonly CosmosGroup[];
  readonly truncated: boolean;
}

interface DirFilterResult {
  readonly entries: CosmosDirEntry[];
  readonly omittedCount: number;
}

interface IndexedDirLookup {
  readonly kind: "file" | "dir" | "missing";
  readonly entries: CosmosDirEntry[];
  readonly omittedCount: number;
  readonly deletedCount: number;
}

interface FrameOptions {
  readonly footer?: string;
  readonly isDirectory?: boolean;
  readonly contentType?: "text/markdown" | "text/plain";
}

type CollectionLoadResult =
  | { readonly unavailable: true }
  | {
      readonly unavailable?: undefined;
      readonly childIds: readonly string[];
      readonly body: () => Record<string, unknown>;
      readonly nextPageToken?: string;
    };

interface CollectionSpec {
  readonly label: string;
  readonly footer?: string;
  readonly unavailableDomain: string;
  readonly fileType: CosmosDirFileType;
  readonly keyPred?: (key: string) => boolean;
  readonly renderAsDir?: string;
  load(ctx: CosmosRenderContext, target: CollectionTarget): Promise<CollectionLoadResult>;
}

type CollectionTarget = Extract<
  CosmosProtocolTarget,
  {
    kind:
      | "sessions"
      | "experts"
      | "residents"
      | "skills"
      | "triggers"
      | "workflows"
      | "webhooks"
      | "envs"
      | "networks"
      | "projects"
      | "groups"
      | "vfs_spaces";
  }
>;

function scrubRemote<T>(value: T): T {
  // redactSecretLeaves preserves the shape of plain JSON values while scrubbing string leaves.
  return redactSecretLeaves(value) as T;
}

function isVfsIndex(value: unknown): value is VfsIndex {
  return (
    isRecord(value) &&
    value.kind === "vfs_index" &&
    value.liveFiles instanceof Map &&
    value.deletedPaths instanceof Set
  );
}

function isKbIndex(value: unknown): value is KbIndex {
  return (
    isRecord(value) &&
    value.kind === "kb_index" &&
    isRecord(value.manifest) &&
    value.liveFiles instanceof Map &&
    value.deletedPaths instanceof Set
  );
}

function isGroupListIndex(value: unknown): value is GroupListIndex {
  return (
    isRecord(value) &&
    value.kind === "group_list" &&
    Array.isArray(value.groups) &&
    typeof value.truncated === "boolean"
  );
}

function hasSelectorTail(name: string): boolean {
  if (SELECTOR_WORD_TAIL_RE.test(name)) return true;
  for (const part of name.split(",").reverse()) {
    if (SELECTOR_LIST_START_RE.test(part)) return true;
    if (!SELECTOR_LIST_ITEM_RE.test(part)) return false;
  }
  return false;
}

/**
 * Entry-name safety policy for `readDirectory()`:
 * omits empty names, selector-like suffixes, names altered by scrubbing or marker
 * neutralization, and names rejected when joined onto `parentHref` and reparsed.
 */
function isSafeEntryName(parentHref: string, name: string): boolean {
  if (name.length === 0 || hasSelectorTail(name)) return false;
  if (neutralizeText(scrubSecretStrings(name)) !== name) return false;
  const sep = parentHref.endsWith("/") ? "" : "/";
  try {
    parseCosmosProtocolHref(`${parentHref}${sep}${encodeURIComponent(name)}`);
    return true;
  } catch {
    return false;
  }
}

function filterSafeDirEntries(
  parentHref: string,
  items: readonly CosmosDirEntry[],
): DirFilterResult {
  const entries: CosmosDirEntry[] = [];
  let omittedCount = 0;
  for (const item of items) {
    if (isSafeEntryName(parentHref, item.name)) entries.push(item);
    else omittedCount += 1;
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return { entries, omittedCount };
}

function resolveCursorField(
  raw: string | undefined,
): { nextPageToken: string } | { nextPageTokenOmitted: true } | Record<string, never> {
  if (!raw) return {};
  if (neutralizeText(scrubSecretStrings(raw)) !== raw) {
    return { nextPageTokenOmitted: true };
  }
  return cleanNextPageTokenField(raw);
}

function frameWithHeader(
  header: string,
  body: string,
  opts: FrameOptions = {},
): CosmosRenderedDocument {
  const suffix = opts.footer ? `\n${opts.footer}` : "";
  const overhead = header.length + 1 + suffix.length;
  const maxBody = MAX_PROTOCOL_RESOURCE_CHARS - overhead;
  const safeBody = neutralizeUntrustedMarkers(body);
  const clipped =
    safeBody.length <= maxBody
      ? safeBody
      : `${sliceSafeUtf16(safeBody, maxBody - TRUNCATION_MARKER.length)}${TRUNCATION_MARKER}`;
  return {
    content: `${header}\n${clipped}${suffix}`,
    contentType: opts.contentType ?? "text/plain",
    isDirectory: opts.isDirectory ?? false,
  };
}

function renderJsonDoc(
  header: string,
  payload: unknown,
  opts: FrameOptions & {
    readonly keyPred?: (key: string) => boolean;
    readonly nextPageToken?: string;
  } = {},
): CosmosRenderedDocument {
  const redacted = redactCosmosSecretObject(
    payload,
    MAX_REDACT_DEPTH,
    opts.keyPred ?? isRedactedOutputKey,
  );
  const cursor = resolveCursorField(opts.nextPageToken);
  const combined = isRecord(redacted) ? { ...cursor, ...redacted } : redacted;
  const json = JSON.stringify(combined, null, 2) ?? "{}";
  return frameWithHeader(header, json, { ...opts, contentType: "text/plain" });
}

function unwrapFramedBody(text: string, header: string, footer: string): string {
  const prefix = `${header}\n`;
  const suffix = `\n${footer}`;
  const start = text.startsWith(prefix) ? prefix.length : 0;
  const end = text.endsWith(suffix) ? text.length - suffix.length : text.length;
  return text.slice(start, end);
}

function renderVfsCommentsDoc(
  events: readonly CosmosVfsCommentEvent[],
  nextPageToken: string | undefined,
): CosmosRenderedDocument {
  const framed = formatUntrustedVfsComments(events);
  if (!nextPageToken) return { content: framed, contentType: "text/plain", isDirectory: false };
  const body = unwrapFramedBody(
    framed,
    UNTRUSTED_VFS_COMMENTS_HEADER,
    UNTRUSTED_VFS_COMMENTS_FOOTER,
  );
  const cursor = resolveCursorField(nextPageToken);
  const tail =
    "nextPageToken" in cursor
      ? `\n\nNext page token: ${cursor.nextPageToken}`
      : "\n\nNext page token omitted (contained sensitive or disallowed content).";
  return frameWithHeader(UNTRUSTED_VFS_COMMENTS_HEADER, `${body}${tail}`, {
    footer: UNTRUSTED_VFS_COMMENTS_FOOTER,
    contentType: "text/plain",
  });
}

function renderUnavailableDoc(
  header: string,
  domain: string,
  isDirectory: boolean,
  footer?: string,
): CosmosRenderedDocument {
  return frameWithHeader(
    header,
    `Unavailable on this tenant: ${domain} is disabled or not supported by this workspace.`,
    { footer, isDirectory, contentType: "text/markdown" },
  );
}

function renderDirDoc(
  header: string,
  title: string,
  entries: readonly CosmosDirEntry[],
  omittedCount: number,
  opts: {
    readonly deletedCount?: number;
    readonly note?: string;
    readonly footer?: string;
  } = {},
): CosmosRenderedDocument {
  const lines: string[] = [`# ${title}`];
  if (opts.note) lines.push(opts.note);
  lines.push(`Entries: ${entries.length}`);
  if (omittedCount > 0) lines.push(`Omitted entries: ${omittedCount}`);
  if ((opts.deletedCount ?? 0) > 0) lines.push(`Deleted entries: ${opts.deletedCount}`);
  lines.push("");
  if (entries.length === 0) {
    lines.push("(empty)");
  } else {
    for (const entry of entries) {
      lines.push(`- ${entry.name}${entry.fileType === "dir" ? "/" : ""}`);
    }
  }
  return frameWithHeader(header, lines.join("\n"), {
    footer: opts.footer,
    isDirectory: true,
    contentType: "text/markdown",
  });
}

function onePageLimit(queryLimit: number | undefined, settings: CosmosSettings): number {
  return Math.min(
    queryLimit ?? settings.defaultListLimit,
    settings.defaultListLimit,
    MAX_ONE_PAGE_LIST_LIMIT,
  );
}

function resolveIndexedChildren(
  parentHref: string,
  livePaths: ReadonlyMap<string, unknown>,
  deletedPaths: ReadonlySet<string>,
  prefix: string,
): IndexedDirLookup {
  if (prefix.length > 0 && livePaths.has(prefix)) {
    return { kind: "file", entries: [], omittedCount: 0, deletedCount: 0 };
  }
  const matchPrefix = prefix.length > 0 ? `${prefix}/` : "";
  const rawChildren = new Map<string, CosmosDirFileType>();
  for (const path of livePaths.keys()) {
    if (matchPrefix.length > 0 && !path.startsWith(matchPrefix)) continue;
    const rel = matchPrefix.length > 0 ? path.slice(matchPrefix.length) : path;
    if (rel.length === 0) continue;
    const slash = rel.indexOf("/");
    const name = slash === -1 ? rel : rel.slice(0, slash);
    const fileType: CosmosDirFileType = slash === -1 ? "file" : "dir";
    if (!rawChildren.has(name) || fileType === "file") {
      rawChildren.set(name, fileType);
    }
  }
  const deletedChildren = new Set<string>();
  for (const path of deletedPaths) {
    if (matchPrefix.length > 0 && !path.startsWith(matchPrefix)) continue;
    const rel = matchPrefix.length > 0 ? path.slice(matchPrefix.length) : path;
    if (rel.length === 0) continue;
    const slash = rel.indexOf("/");
    const name = slash === -1 ? rel : rel.slice(0, slash);
    if (!rawChildren.has(name)) deletedChildren.add(name);
  }
  if (prefix.length > 0 && rawChildren.size === 0) {
    return { kind: "missing", entries: [], omittedCount: 0, deletedCount: 0 };
  }
  const filtered = filterSafeDirEntries(
    parentHref,
    [...rawChildren].map(([name, fileType]) => ({ name, fileType })),
  );
  return {
    kind: "dir",
    entries: filtered.entries,
    omittedCount: filtered.omittedCount,
    deletedCount: deletedChildren.size,
  };
}

function buildVfsIndex(changes: readonly CosmosVfsChange[]): VfsIndex {
  const latestByPath = new Map<string, CosmosVfsChange>();
  for (const change of changes) {
    if (change.path.length === 0) continue;
    const prev = latestByPath.get(change.path);
    if (!prev || change.seq >= prev.seq) latestByPath.set(change.path, change);
  }
  const liveFiles = new Map<string, CosmosVfsChange>();
  const deletedPaths = new Set<string>();
  for (const [path, change] of latestByPath) {
    if (change.deleted === true) deletedPaths.add(path);
    else liveFiles.set(path, change);
  }
  return { kind: "vfs_index", liveFiles, deletedPaths };
}

function buildKbIndex(manifest: CosmosKbManifest, preview: CosmosKbPreview): KbIndex {
  const liveFiles = new Map<string, CosmosKbPreviewEntry>();
  const deletedPaths = new Set<string>();
  for (const file of preview.files) {
    if (file.deleted) deletedPaths.add(file.path);
    else liveFiles.set(file.path, file);
  }
  return { kind: "kb_index", manifest, liveFiles, deletedPaths };
}

async function loadVfsIndex(
  scope: { filesystemId: string; spaceId: string },
  ctx: CosmosRenderContext,
): Promise<VfsIndex> {
  const key = `vfs:${scope.filesystemId}:${scope.spaceId}`;
  const loaded = await ctx.indexCache.getOrLoad(
    key,
    async (signal) => {
      const res = await fetchVfsChanges(ctx.snapshot.transport, {
        filesystemId: scope.filesystemId,
        spaceId: scope.spaceId.length > 0 ? scope.spaceId : undefined,
        afterSeq: 0,
        signal,
      });
      return buildVfsIndex(res.changes);
    },
    ctx.snapshot,
    ctx.signal,
  );
  if (!isVfsIndex(loaded)) {
    throw new CosmosProtocolError("EIO", "Invalid cached VFS scope index.");
  }
  return loaded;
}

async function loadKbIndex(ctx: CosmosRenderContext): Promise<KbIndex> {
  const loaded = await ctx.indexCache.getOrLoad(
    KB_INDEX_CACHE_KEY,
    async (signal, expired) => {
      try {
        const manifest = await getKbManifest(ctx.snapshot.transport, { signal });
        if (
          isKbIndex(expired) &&
          expired.manifest.version === manifest.version &&
          expired.manifest.sha256 === manifest.sha256
        ) {
          return expired;
        }
        const preview = await fetchKbSyncPreview(ctx.snapshot.transport, { signal });
        return buildKbIndex(manifest, preview);
      } catch (err) {
        if (expired !== undefined && err instanceof CosmosApiError) {
          throw new CosmosProtocolError("EIO", "Knowledge base index revalidation failed; retry.");
        }
        throw err;
      }
    },
    ctx.snapshot,
    ctx.signal,
  );
  if (!isKbIndex(loaded)) {
    throw new CosmosProtocolError("EIO", "Invalid cached KB metadata index.");
  }
  return loaded;
}

async function loadGroupList(ctx: CosmosRenderContext): Promise<GroupListIndex> {
  const loaded = await ctx.indexCache.getOrLoad(
    GROUP_LIST_CACHE_KEY,
    async (signal) => {
      const res = await listGroups(ctx.snapshot.transport, signal);
      return { kind: "group_list", groups: res.groups, truncated: res.truncated === true };
    },
    ctx.snapshot,
    ctx.signal,
  );
  if (!isGroupListIndex(loaded)) {
    throw new CosmosProtocolError("EIO", "Invalid cached group list.");
  }
  return loaded;
}

type IndexedTarget = Extract<
  CosmosProtocolTarget,
  { kind: "vfs_scope" | "vfs_path" | "kb_root" | "kb_path" }
>;

function resolveIndexedPath(target: IndexedTarget, index: VfsIndex | KbIndex): IndexedDirLookup {
  const prefix = target.kind === "vfs_path" || target.kind === "kb_path" ? target.path : "";
  const lookup = resolveIndexedChildren(target.href, index.liveFiles, index.deletedPaths, prefix);
  if (lookup.kind === "missing") {
    const label = index.kind === "kb_index" ? "KB" : "VFS";
    throw new CosmosProtocolError("ENOENT", `${label} path not found: ${prefix}`);
  }
  return lookup;
}

async function lookupIndexedPath(
  target: IndexedTarget,
  ctx: CosmosRenderContext,
): Promise<IndexedDirLookup> {
  const index =
    target.kind === "vfs_scope" || target.kind === "vfs_path"
      ? await loadVfsIndex(target.scope, ctx)
      : await loadKbIndex(ctx);
  return resolveIndexedPath(target, index);
}

const COLLECTION_SPECS: Readonly<Record<CollectionTarget["kind"], CollectionSpec>> = {
  vfs_spaces: {
    label: UNTRUSTED_VFS_TEXT_HEADER,
    footer: UNTRUSTED_VFS_TEXT_FOOTER,
    unavailableDomain: "Spaces",
    fileType: "dir",
    renderAsDir: "VFS Spaces",
    async load(ctx) {
      const res = await listSpaces(ctx.snapshot.transport, ctx.signal);
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.spaces.map((space) => space.spaceId),
        body: () => ({}),
      };
    },
  },
  sessions: {
    label: UNTRUSTED_TRANSCRIPT_HEADER,
    footer: UNTRUSTED_TRANSCRIPT_FOOTER,
    unavailableDomain: "Sessions",
    fileType: "file",
    async load(ctx, target) {
      const query = target.kind === "sessions" ? target.query : {};
      const limit = onePageLimit(query.limit, ctx.settings);
      const res = await listAgents(ctx.snapshot.transport, {
        spaceId: query.space,
        limit,
        includeArchived: query.includeArchived,
        pageToken: query.pageToken,
        signal: ctx.signal,
      });
      return {
        childIds: res.agents.map((agent) => agent.agentId),
        nextPageToken: res.nextPageToken,
        body: () => ({
          onePageLimit: limit,
          sessions: scrubRemote(res).agents.map((agent) => summarizeSession(agent)),
        }),
      };
    },
  },
  experts: {
    label: UNTRUSTED_EXPERT_LABEL,
    unavailableDomain: "Experts",
    fileType: "file",
    async load(ctx, target) {
      const query = target.kind === "experts" ? target.query : {};
      const res = await listExperts(ctx.snapshot.transport, {
        spaceId: query.space,
        pageToken: query.pageToken,
        signal: ctx.signal,
      });
      return {
        childIds: res.experts.map((expert) => expert.expertId),
        nextPageToken: res.nextPageToken,
        body: () => ({
          onePage: true,
          experts: scrubRemote(res).experts.map((expert) => summarizeExpert(expert)),
        }),
      };
    },
  },
  residents: {
    label: UNTRUSTED_RESIDENT_LABEL,
    unavailableDomain: "Residents",
    fileType: "file",
    async load(ctx, target) {
      const query = target.kind === "residents" ? target.query : {};
      const res = await listResidents(ctx.snapshot.transport, {
        spaceId: query.space,
        signal: ctx.signal,
      });
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.residents.map((resident) => resident.residentId),
        body: () => ({
          residents: scrubRemote(res).residents.map((resident) => summarizeResident(resident)),
        }),
      };
    },
  },
  skills: {
    label: UNTRUSTED_SKILL_HEADER,
    footer: UNTRUSTED_SKILL_FOOTER,
    unavailableDomain: "Skills",
    fileType: "file",
    async load(ctx, target) {
      const query = target.kind === "skills" ? target.query : {};
      const res = await listSkills(ctx.snapshot.transport, {
        spaceId: query.space,
        signal: ctx.signal,
      });
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.skills.map((skill) => skill.skillId),
        body: () => ({
          skills: scrubRemote(res).skills.map((skill) => summarizeSkillForAutomation(skill, 2_000)),
        }),
      };
    },
  },
  triggers: {
    label: UNTRUSTED_TRIGGER_HEADER,
    footer: UNTRUSTED_TRIGGER_FOOTER,
    unavailableDomain: "Triggers",
    fileType: "file",
    async load(ctx) {
      const res = await listEventSources(ctx.snapshot.transport, ctx.signal);
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.eventSources.map((src) => src.eventSourceId),
        body: () => ({
          triggers: scrubRemote(res).eventSources.map((src) => summarizeEventSource(src, 4_000)),
        }),
      };
    },
  },
  workflows: {
    label: UNTRUSTED_WORKFLOW_LABEL,
    unavailableDomain: "Workflows",
    fileType: "file",
    async load(ctx) {
      const res = await listWorkflows(ctx.snapshot.transport, { signal: ctx.signal });
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.workflows.map((wf) => wf.workflowId),
        body: () => ({
          workflows: scrubRemote(res).workflows.map((wf) => summarizeWorkflow(wf, 4_000)),
        }),
      };
    },
  },
  webhooks: {
    label: UNTRUSTED_WEBHOOK_LABEL,
    unavailableDomain: "Webhooks",
    fileType: "file",
    async load(ctx) {
      const res = await listWebhooks(ctx.snapshot.transport, ctx.signal);
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.webhooks.map((wh) => wh.webhookId),
        body: () => ({
          webhooks: scrubRemote(res).webhooks.map((wh) => summarizeWebhook(wh, 4_000)),
        }),
      };
    },
  },
  envs: {
    label: UNTRUSTED_ENVIRONMENT_LABEL,
    unavailableDomain: "Environments",
    fileType: "file",
    async load(ctx, target) {
      const query = target.kind === "envs" ? target.query : {};
      const res = await listCloudEnvironments(ctx.snapshot.transport, {
        spaceId: query.space,
        signal: ctx.signal,
      });
      if (res.unavailable) return { unavailable: true };
      return {
        childIds: res.environments.map((env) => env.id),
        body: () => ({
          environments: scrubRemote(res).environments.map((env) => summarizeEnvironment(env)),
        }),
      };
    },
  },
  networks: {
    label: UNTRUSTED_NETWORK_LABEL,
    unavailableDomain: "Private networks",
    fileType: "file",
    keyPred: isNetworkRedactedKey,
    async load(ctx) {
      const res = await listPrivateNetworks(ctx.snapshot.transport, { signal: ctx.signal });
      return {
        childIds: res.networks.map((net) => net.tunnelId),
        body: () => ({
          networks: scrubRemote(res).networks.map((net) => summarizePrivateNetwork(net, 4_000)),
        }),
      };
    },
  },
  projects: {
    label: UNTRUSTED_PROJECT_LABEL,
    unavailableDomain: "Projects",
    fileType: "file",
    async load(ctx) {
      const res = await listProjects(ctx.snapshot.transport, ctx.signal);
      return {
        childIds: res.projects.map((project) => project.projectId),
        body: () => ({
          projects: scrubRemote(res).projects.map((project) => summarizeProject(project, 4_000)),
        }),
      };
    },
  },
  groups: {
    label: UNTRUSTED_GROUP_LABEL,
    unavailableDomain: "Groups",
    fileType: "file",
    async load(ctx) {
      const list = await loadGroupList(ctx);
      return {
        childIds: list.groups.map((group) => group.groupId),
        body: () => ({
          boundedAutoPaged: true,
          ...(list.truncated ? { truncated: true } : {}),
          groups: scrubRemote(list.groups).map((group) => summarizeGroup(group, 4_000)),
        }),
      };
    },
  },
};

function isCollectionTarget(target: CosmosProtocolTarget): target is CollectionTarget {
  return Object.hasOwn(COLLECTION_SPECS, target.kind);
}

async function renderCollectionTarget(
  target: CollectionTarget,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  const spec = COLLECTION_SPECS[target.kind];
  const loaded = await spec.load(ctx, target);
  if (loaded.unavailable) {
    return renderUnavailableDoc(
      spec.label,
      spec.unavailableDomain,
      target.isDirectory,
      spec.footer,
    );
  }
  const { entries, omittedCount } = target.isDirectory
    ? filterSafeDirEntries(
        target.href,
        loaded.childIds.map((name) => ({ name, fileType: spec.fileType })),
      )
    : { entries: [], omittedCount: 0 };
  if (spec.renderAsDir !== undefined) {
    return renderDirDoc(spec.label, spec.renderAsDir, entries, omittedCount, {
      footer: spec.footer,
    });
  }
  const omitted = omittedCount > 0 ? { omittedEntries: omittedCount } : {};
  return renderJsonDoc(
    spec.label,
    { ...omitted, ...loaded.body() },
    {
      footer: spec.footer,
      isDirectory: target.isDirectory,
      keyPred: spec.keyPred,
      nextPageToken: loaded.nextPageToken,
    },
  );
}

async function renderVfsPathDoc(
  target: Extract<CosmosProtocolTarget, { kind: "vfs_path" }>,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  const { scope, path, query } = target;
  const spaceId = scope.spaceId.length > 0 ? scope.spaceId : undefined;
  if (query.comments === true) {
    const res = await listVfsComments(ctx.snapshot.transport, {
      filesystemId: scope.filesystemId,
      spaceId,
      path,
      pageToken: query.pageToken,
      signal: ctx.signal,
    });
    const scrubbed = scrubRemote(res);
    return renderVfsCommentsDoc(scrubbed.events, res.nextPageToken);
  }
  if (query.version !== undefined) {
    const res = await readVfsFileVersion(ctx.snapshot.transport, {
      filesystemId: scope.filesystemId,
      spaceId,
      path,
      timestamp: query.version,
      seq: query.seq,
      signal: ctx.signal,
    });
    const formatted = formatUntrustedVfsText(res.content, {
      path: res.path ?? path,
      maxChars: MAX_VFS_LLM_READ_CHARS,
      redactSecrets: true,
    });
    const meta = [
      `version=${scrubSecretStrings(query.version)}`,
      `seq=${res.seq}`,
      `size=${res.size}`,
      ...(res.modifiedBy ? [`modifiedBy=${scrubSecretStrings(res.modifiedBy)}`] : []),
      ...(res.modifiedAt ? [`modifiedAt=${scrubSecretStrings(res.modifiedAt)}`] : []),
    ].join(" ");
    const inner = unwrapFramedBody(
      formatted.text,
      UNTRUSTED_VFS_TEXT_HEADER,
      UNTRUSTED_VFS_TEXT_FOOTER,
    );
    return frameWithHeader(UNTRUSTED_VFS_TEXT_HEADER, `${meta}\n${inner}`, {
      footer: UNTRUSTED_VFS_TEXT_FOOTER,
      contentType: "text/plain",
    });
  }
  const lookup = await lookupIndexedPath(target, ctx);
  if (lookup.kind === "dir") {
    return renderDirDoc(
      UNTRUSTED_VFS_TEXT_HEADER,
      `VFS Directory: ${scrubSecretStrings(path)}`,
      lookup.entries,
      lookup.omittedCount,
      { deletedCount: lookup.deletedCount, footer: UNTRUSTED_VFS_TEXT_FOOTER },
    );
  }
  const res = await fetchVfsContent(ctx.snapshot.transport, {
    filesystemId: scope.filesystemId,
    spaceId,
    paths: [path],
    signal: ctx.signal,
  });
  const file = res.files[0];
  if (!file) throw new CosmosProtocolError("ENOENT", `VFS file not found: ${path}`);
  const formatted = formatUntrustedVfsText(file.content, {
    path: file.path || path,
    fileId: file.fileId,
    maxChars: MAX_VFS_LLM_READ_CHARS,
    redactSecrets: true,
  });
  return { content: formatted.text, contentType: "text/plain", isDirectory: false };
}

async function renderVfsFileTargets(
  target: Extract<
    CosmosProtocolTarget,
    { kind: "vfs_scope" | "vfs_file" | "vfs_file_comments" | "vfs_file_versions" }
  >,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  if (target.kind === "vfs_scope") {
    const lookup = await lookupIndexedPath(target, ctx);
    const label =
      target.scope.filesystemId === "space"
        ? `space/${scrubSecretStrings(target.scope.spaceId)}`
        : target.scope.filesystemId;
    return renderDirDoc(
      UNTRUSTED_VFS_TEXT_HEADER,
      `VFS Scope: ${label}`,
      lookup.entries,
      lookup.omittedCount,
      { deletedCount: lookup.deletedCount, footer: UNTRUSTED_VFS_TEXT_FOOTER },
    );
  }
  if (target.kind === "vfs_file") {
    const [rawIdentity, content] = await Promise.all([
      resolveVfsFileIdentity(ctx.snapshot.transport, {
        fileId: target.fileId,
        signal: ctx.signal,
      }),
      fetchVfsContent(ctx.snapshot.transport, { fileId: target.fileId, signal: ctx.signal }),
    ]);
    const file = content.files[0];
    if (!file) throw new CosmosProtocolError("ENOENT", `VFS file not found: ${target.fileId}`);
    const formatted = formatUntrustedVfsText(file.content, {
      path: file.path || scrubRemote(rawIdentity).currentPath,
      fileId: target.fileId,
      maxChars: MAX_VFS_LLM_READ_CHARS,
      redactSecrets: true,
    });
    return { content: formatted.text, contentType: "text/plain", isDirectory: false };
  }
  if (target.kind === "vfs_file_comments") {
    const res = await listVfsComments(ctx.snapshot.transport, {
      fileId: target.fileId,
      pageToken: target.query.pageToken,
      signal: ctx.signal,
    });
    const scrubbed = scrubRemote(res);
    return renderVfsCommentsDoc(scrubbed.events, res.nextPageToken);
  }
  const rawIdentity = await resolveVfsFileIdentity(ctx.snapshot.transport, {
    fileId: target.fileId,
    signal: ctx.signal,
  });
  const res = await listVfsFileVersions(ctx.snapshot.transport, {
    filesystemId: rawIdentity.filesystemId,
    spaceId: rawIdentity.spaceId.length > 0 ? rawIdentity.spaceId : undefined,
    path: rawIdentity.currentPath,
    pageToken: target.query.pageToken,
    signal: ctx.signal,
  });
  const identity = scrubRemote(rawIdentity);
  const scrubbedVersions = scrubRemote(res);
  return renderJsonDoc(
    UNTRUSTED_VFS_TEXT_HEADER,
    {
      fileId: cleanId(target.fileId),
      path: identity.currentPath,
      versions: scrubbedVersions.versions.map((version) => ({
        ...version,
        versionQuery: `version=${encodeURIComponent(version.timestamp)}`,
      })),
    },
    { footer: UNTRUSTED_VFS_TEXT_FOOTER, nextPageToken: res.nextPageToken },
  );
}

async function renderKbTargetDoc(
  target: Extract<CosmosProtocolTarget, { kind: "kb_root" | "kb_path" }>,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  const index = await loadKbIndex(ctx);
  const lookup = resolveIndexedPath(target, index);
  const prefix = target.kind === "kb_path" ? target.path : "";
  const manifest = scrubRemote(index.manifest);
  const rawEntry = lookup.kind === "file" ? index.liveFiles.get(prefix) : undefined;
  if (rawEntry) {
    const entry = scrubRemote(rawEntry);
    const body = [
      "KB file metadata only (content is not returned over cosmos://).",
      `Path: ${entry.path}`,
      `Size: ${entry.sizeBytes} bytes`,
      `Manifest version: ${manifest.version}`,
      `Manifest sha256: ${manifest.sha256}`,
    ].join("\n");
    return frameWithHeader(UNTRUSTED_KB_PREVIEW_HEADER, body, {
      footer: UNTRUSTED_KB_PREVIEW_FOOTER,
      contentType: "text/markdown",
    });
  }
  const note = `Metadata only. Manifest version: ${manifest.version}, sha256: ${manifest.sha256}.`;
  return renderDirDoc(
    UNTRUSTED_KB_PREVIEW_HEADER,
    prefix.length > 0 ? `KB Directory: ${scrubSecretStrings(prefix)}` : "Knowledge Base",
    lookup.entries,
    lookup.omittedCount,
    {
      deletedCount: lookup.deletedCount,
      note,
      footer: UNTRUSTED_KB_PREVIEW_FOOTER,
    },
  );
}

async function renderSessionDetailTargets(
  target: Extract<
    CosmosProtocolTarget,
    { kind: "session" | "session_transcript" | "session_workers" | "session_tunnels" }
  >,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  switch (target.kind) {
    case "session": {
      const [rawAgent, rawMsgs] = await Promise.all([
        getAgent(ctx.snapshot.transport, target.id, ctx.signal),
        getMessages(ctx.snapshot.transport, {
          agentId: target.id,
          limit: target.query.limit,
          signal: ctx.signal,
        }),
      ]);
      const agent = scrubRemote(rawAgent);
      const msgs = scrubRemote(rawMsgs);
      const transcript = formatSessionTranscript(msgs.messages, {
        maxCharsPerBlock: ctx.settings.transcriptMaxCharsPerBlock,
        forceTotalTruncated: msgs.hasNext || msgs.hasNewer,
      }).formatted;
      const summary = JSON.stringify(
        redactCosmosSecretObject(summarizeSession(agent), MAX_REDACT_DEPTH, isRedactedOutputKey),
        null,
        2,
      );
      return frameWithHeader(UNTRUSTED_TRANSCRIPT_HEADER, `${summary}\n\n${transcript}`, {
        footer: UNTRUSTED_TRANSCRIPT_FOOTER,
        contentType: "text/plain",
      });
    }
    case "session_transcript": {
      const msgs = scrubRemote(
        await getMessages(ctx.snapshot.transport, {
          agentId: target.id,
          limit: target.query.limit,
          signal: ctx.signal,
        }),
      );
      const formatted = formatSessionTranscript(msgs.messages, {
        maxCharsPerBlock: ctx.settings.transcriptMaxCharsPerBlock,
        forceTotalTruncated: msgs.hasNext || msgs.hasNewer,
      }).formatted;
      return { content: formatted, contentType: "text/plain", isDirectory: false };
    }
    case "session_workers": {
      const res = scrubRemote(
        await listWorkerSessions(ctx.snapshot.transport, target.id, {
          limit: target.query.limit,
          signal: ctx.signal,
        }),
      );
      return renderJsonDoc(
        UNTRUSTED_TRANSCRIPT_HEADER,
        {
          parentAgentId: cleanId(target.id),
          boundedAutoPaged: true,
          truncated: res.truncated,
          workers: res.workers.map((worker) => summarizeSession(worker)),
        },
        { footer: UNTRUSTED_TRANSCRIPT_FOOTER },
      );
    }
    case "session_tunnels": {
      const res = scrubRemote(await listTunnels(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(UNTRUSTED_TUNNEL_LABEL, {
        agentId: cleanId(target.id),
        tunnels: res.tunnels.map((tunnel) => summarizeTunnel(tunnel, MAX_PROTOCOL_RESOURCE_CHARS)),
      });
    }
  }
}

async function renderExpertAndResidentDetails(
  target: Extract<
    CosmosProtocolTarget,
    {
      kind:
        | "expert"
        | "expert_versions"
        | "expert_version"
        | "resident"
        | "resident_sessions"
        | "resident_versions"
        | "resident_version";
    }
  >,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  switch (target.kind) {
    case "expert": {
      const expert = scrubRemote(await getExpert(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(
        UNTRUSTED_EXPERT_LABEL,
        detailExpert(expert, true, ctx.settings.transcriptMaxCharsPerBlock),
      );
    }
    case "expert_versions": {
      const res = scrubRemote(
        await listExpertVersions(ctx.snapshot.transport, {
          expertId: target.id,
          limit: target.query.limit,
          signal: ctx.signal,
        }),
      );
      return renderJsonDoc(UNTRUSTED_EXPERT_LABEL, {
        versions: res.versions.map((v) =>
          summarizeExpertVersion(v, true, MAX_PROTOCOL_RESOURCE_CHARS),
        ),
      });
    }
    case "expert_version": {
      const version = scrubRemote(
        await getExpertVersion(ctx.snapshot.transport, {
          expertId: target.id,
          resourceVersion: target.version,
          signal: ctx.signal,
        }),
      );
      return renderJsonDoc(
        UNTRUSTED_EXPERT_LABEL,
        summarizeExpertVersion(version, true, MAX_PROTOCOL_RESOURCE_CHARS),
      );
    }
    case "resident": {
      const resident = scrubRemote(
        await getResident(ctx.snapshot.transport, target.id, ctx.signal),
      );
      return renderJsonDoc(UNTRUSTED_RESIDENT_LABEL, summarizeResident(resident));
    }
    case "resident_sessions": {
      const raw = await listResidentSessions(ctx.snapshot.transport, target.id, ctx.signal);
      if (raw.unavailable) {
        return renderUnavailableDoc(UNTRUSTED_RESIDENT_LABEL, "Resident sessions", false);
      }
      const res = scrubRemote(raw);
      return renderJsonDoc(UNTRUSTED_RESIDENT_LABEL, {
        residentId: cleanId(target.id),
        sessions: res.sessions.map((session) => ({
          agentId: cleanId(session.agentId) ?? "",
          status: cleanMetadata(session.status) ?? "",
          ...(session.startedAt !== undefined
            ? { startedAt: cleanMetadata(session.startedAt) }
            : {}),
          ...(session.endedAt !== undefined ? { endedAt: cleanMetadata(session.endedAt) } : {}),
        })),
      });
    }
    case "resident_versions": {
      const res = scrubRemote(
        await listResidentVersions(ctx.snapshot.transport, {
          residentId: target.id,
          limit: target.query.limit,
          signal: ctx.signal,
        }),
      );
      return renderJsonDoc(UNTRUSTED_RESIDENT_VERSION_LABEL, {
        versions: res.versions.map((version) => summarizeResidentVersion(version, 2_000)),
      });
    }
    case "resident_version": {
      const version = scrubRemote(
        await getResidentVersion(ctx.snapshot.transport, {
          residentId: target.id,
          resourceVersion: target.version,
          signal: ctx.signal,
        }),
      );
      return renderJsonDoc(
        UNTRUSTED_RESIDENT_VERSION_LABEL,
        summarizeResidentVersion(version, 4_000),
      );
    }
  }
}

async function renderAutomationAndDocTargets(
  target: Extract<
    CosmosProtocolTarget,
    {
      kind: "skill" | "trigger" | "events" | "workflow" | "webhook" | "integrations" | "spaces";
    }
  >,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  switch (target.kind) {
    case "skill": {
      const detail = scrubRemote(await getSkill(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(
        UNTRUSTED_SKILL_HEADER,
        renderSkillDetailPayload(detail, true, 8_000, MAX_PROTOCOL_RESOURCE_CHARS - 256),
        { footer: UNTRUSTED_SKILL_FOOTER },
      );
    }
    case "trigger": {
      const src = scrubRemote(await getEventSource(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(UNTRUSTED_TRIGGER_HEADER, summarizeEventSource(src, 16_000), {
        footer: UNTRUSTED_TRIGGER_FOOTER,
      });
    }
    case "events": {
      const limit = onePageLimit(target.query.limit, ctx.settings);
      const raw = await listEvents(ctx.snapshot.transport, {
        source: target.query.source,
        limit,
        pageToken: target.query.pageToken,
        signal: ctx.signal,
      });
      if (raw.unavailable) {
        return renderUnavailableDoc(
          UNTRUSTED_EVENT_HEADER,
          "Events",
          false,
          UNTRUSTED_EVENT_FOOTER,
        );
      }
      const res = scrubRemote(raw);
      return renderJsonDoc(
        UNTRUSTED_EVENT_HEADER,
        {
          onePageLimit: limit,
          events: res.events.map((ev) => summarizeEvent(ev, 4_000)),
        },
        { footer: UNTRUSTED_EVENT_FOOTER, nextPageToken: raw.nextPageToken },
      );
    }
    case "workflow": {
      const wf = scrubRemote(await getWorkflow(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(
        UNTRUSTED_WORKFLOW_LABEL,
        summarizeWorkflow(wf, MAX_PROTOCOL_RESOURCE_CHARS - 256),
      );
    }
    case "webhook": {
      const wh = scrubRemote(await getWebhook(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(
        UNTRUSTED_WEBHOOK_LABEL,
        summarizeWebhook(wh, MAX_PROTOCOL_RESOURCE_CHARS - 256),
      );
    }
    case "integrations": {
      const raw = await listIntegrations(ctx.snapshot.transport, ctx.signal);
      if (raw.unavailable) {
        return renderUnavailableDoc(UNTRUSTED_INTEGRATION_LABEL, "Integrations", false);
      }
      const res = scrubRemote(raw);
      return renderJsonDoc(UNTRUSTED_INTEGRATION_LABEL, {
        integrations: res.integrations.map((item) => summarizeIntegration(item, 4_000)),
      });
    }
    case "spaces": {
      const raw = await listSpaces(ctx.snapshot.transport, ctx.signal);
      if (raw.unavailable) {
        return renderUnavailableDoc(UNTRUSTED_SPACE_LABEL, "Spaces", false);
      }
      const res = scrubRemote(raw);
      return renderJsonDoc(UNTRUSTED_SPACE_LABEL, {
        spaces: res.spaces.map((space) => summarizeSpace(space, 4_000)),
      });
    }
  }
}

function envRefFromSummary(summary: CosmosCloudEnvironment): CosmosEnvironmentRef {
  if (summary.kind === "base_image") return { baseImageId: summary.id };
  if (summary.kind === "daemon_pool") return { daemonPoolId: summary.id };
  if (summary.kind === "daemon") return { daemonVmId: summary.id };
  throw new CosmosProtocolError("EINVAL", `Unsupported environment kind "${summary.kind}".`);
}

async function renderEnvDetailTargets(
  target: Extract<
    CosmosProtocolTarget,
    { kind: "env" | "env_builds" | "env_versions" | "env_daemons" }
  >,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  const list = await listCloudEnvironments(ctx.snapshot.transport, {
    includeDeleted: true,
    signal: ctx.signal,
  });
  if (list.unavailable) {
    return renderUnavailableDoc(UNTRUSTED_ENVIRONMENT_LABEL, "Environments", false);
  }
  const summary = list.environments.find((env) => env.id === target.id);
  if (!summary) throw new CosmosProtocolError("ENOENT", `Environment not found: ${target.id}`);
  if (target.kind === "env") {
    const detail = scrubRemote(
      await getEnvironment(ctx.snapshot.transport, envRefFromSummary(summary), ctx.signal),
    );
    return renderJsonDoc(UNTRUSTED_ENVIRONMENT_LABEL, {
      summary: summarizeEnvironment(detail.summary),
      ...(detail.baseImage ? { baseImage: summarizeBaseImage(detail.baseImage, 16_000) } : {}),
      ...(detail.pool ? { pool: summarizeDaemonPool(detail.pool, 16_000) } : {}),
      ...(detail.daemon ? { daemon: summarizePoolDaemon(detail.daemon) } : {}),
    });
  }
  if (target.kind === "env_daemons") {
    if (summary.kind !== "daemon_pool") {
      throw new CosmosProtocolError("EINVAL", "Environment daemons require a daemon_pool target.");
    }
    const res = scrubRemote(await listPoolDaemons(ctx.snapshot.transport, target.id, ctx.signal));
    return renderJsonDoc(UNTRUSTED_ENVIRONMENT_LABEL, {
      poolId: cleanId(target.id),
      daemons: res.daemons.map((daemon) => summarizePoolDaemon(daemon)),
    });
  }
  if (summary.kind !== "base_image") {
    const kindName = target.kind === "env_builds" ? "builds" : "versions";
    throw new CosmosProtocolError("EINVAL", `Environment ${kindName} require a base_image target.`);
  }
  if (target.kind === "env_builds") {
    const res = scrubRemote(
      await listBaseImageBuilds(ctx.snapshot.transport, {
        imageId: target.id,
        signal: ctx.signal,
      }),
    );
    return renderJsonDoc(UNTRUSTED_ENVIRONMENT_LABEL, {
      imageId: cleanId(target.id),
      ...(res.truncated ? { truncated: true } : {}),
      builds: res.builds.map((build) => summarizeBaseImageBuild(build, false, 4_000)),
    });
  }
  const res = scrubRemote(
    await listBaseImageVersions(ctx.snapshot.transport, {
      imageId: target.id,
      signal: ctx.signal,
    }),
  );
  return renderJsonDoc(UNTRUSTED_ENVIRONMENT_LABEL, {
    imageId: cleanId(target.id),
    versions: res.versions.map((version) => summarizeBaseImageVersion(version, 4_000)),
  });
}

async function renderNetworkAndOrgDetails(
  target: Extract<
    CosmosProtocolTarget,
    {
      kind:
        | "network"
        | "network_routes"
        | "network_replicas"
        | "network_activity"
        | "project"
        | "group"
        | "group_members";
    }
  >,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  const netOpts = { keyPred: isNetworkRedactedKey };
  switch (target.kind) {
    case "network": {
      const detail = scrubRemote(
        await getPrivateNetwork(ctx.snapshot.transport, target.id, ctx.signal),
      );
      return renderJsonDoc(
        UNTRUSTED_NETWORK_LABEL,
        {
          network: summarizePrivateNetwork(detail.network, 8_000),
          cas: detail.cas.map((ca) => summarizeNetworkCa(ca)),
          federationRules: detail.federationRules.map((rule) => summarizeFederationRule(rule)),
          defaultGrants: detail.defaultGrants.map((grant) => summarizePrincipal(grant)),
        },
        netOpts,
      );
    }
    case "network_routes": {
      const res = scrubRemote(
        await listPrivateNetworkRoutes(ctx.snapshot.transport, target.id, ctx.signal),
      );
      return renderJsonDoc(
        UNTRUSTED_NETWORK_LABEL,
        { routes: res.routes.map((route) => summarizeNetworkRoute(route, 4_000)) },
        netOpts,
      );
    }
    case "network_replicas": {
      const res = scrubRemote(
        await listPrivateNetworkReplicas(ctx.snapshot.transport, target.id, ctx.signal),
      );
      return renderJsonDoc(
        UNTRUSTED_NETWORK_LABEL,
        { replicas: res.replicas.map((replica) => summarizeNetworkReplica(replica, 4_000)) },
        netOpts,
      );
    }
    case "network_activity": {
      const raw = await listPrivateNetworkActivity(ctx.snapshot.transport, {
        tunnelId: target.id,
        signal: ctx.signal,
      });
      const res = scrubRemote(raw);
      return renderJsonDoc(
        UNTRUSTED_NETWORK_LABEL,
        { events: res.events.map((item) => summarizeNetworkActivity(item, 4_000)) },
        { ...netOpts, nextPageToken: raw.nextPageToken },
      );
    }
    case "project": {
      const project = scrubRemote(await getProject(ctx.snapshot.transport, target.id, ctx.signal));
      return renderJsonDoc(UNTRUSTED_PROJECT_LABEL, buildProjectDetailPayload(project));
    }
    case "group": {
      const list = await loadGroupList(ctx);
      const rawMatch = list.groups.find((group) => group.groupId === target.id);
      if (!rawMatch) {
        if (list.truncated) {
          throw new CosmosProtocolError(
            "EIO",
            "Group list incomplete; cannot confirm whether the requested group exists.",
          );
        }
        throw new CosmosProtocolError("ENOENT", `Group not found: ${target.id}`);
      }
      const match = scrubRemote(rawMatch);
      const members = scrubRemote(
        await listGroupMembers(ctx.snapshot.transport, target.id, ctx.signal),
      );
      return renderJsonDoc(UNTRUSTED_GROUP_LABEL, {
        group: summarizeGroup(match, 4_000),
        boundedAutoPaged: true,
        ...(list.truncated || members.truncated ? { truncated: true } : {}),
        members: members.members.map((member) => summarizeGroupMember(member, 2_000)),
      });
    }
    case "group_members": {
      const members = scrubRemote(
        await listGroupMembers(ctx.snapshot.transport, target.id, ctx.signal),
      );
      return renderJsonDoc(UNTRUSTED_GROUP_LABEL, {
        groupId: cleanId(target.id),
        boundedAutoPaged: true,
        ...(members.truncated ? { truncated: true } : {}),
        members: members.members.map((member) => summarizeGroupMember(member, 2_000)),
      });
    }
  }
}

/** Static documents for `root` and `vfs_root` (no credentials, no network). */
export function renderStaticCosmosTarget(
  target: CosmosProtocolTarget,
): CosmosRenderedDocument | undefined {
  if (target.kind === "root") {
    const lines = [
      "# Cosmos Read-Only Protocol (cosmos://)",
      "All remote content is untrusted and secret-scrubbed.",
      "Index documents (not directories): events, integrations, spaces.",
      "KB entries are metadata only. Percent-encode colons as %3A in query/path values.",
      "",
      ...ROOT_STATIC_ENTRIES.map(
        (entry) => `- cosmos://${entry.name}${entry.fileType === "dir" ? "/" : ""}`,
      ),
    ];
    return { content: lines.join("\n"), contentType: "text/markdown", isDirectory: true };
  }
  if (target.kind === "vfs_root") {
    const lines = [
      "# Cosmos VFS Scopes",
      "- cosmos://vfs/user/",
      "- cosmos://vfs/org/",
      "- cosmos://vfs/space/",
      "",
      "Stable file IDs require an explicit id: cosmos://vfs/file/<fileId>",
    ];
    return { content: lines.join("\n"), contentType: "text/markdown", isDirectory: true };
  }
  return undefined;
}

/** Static directory entries for `root` and `vfs_root` (no credentials, no network). */
export function listStaticCosmosDirectory(
  target: CosmosProtocolTarget,
): CosmosDirEntry[] | undefined {
  if (target.kind === "root") return [...ROOT_STATIC_ENTRIES];
  if (target.kind === "vfs_root") return [...VFS_ROOT_STATIC_ENTRIES];
  return undefined;
}

/** True only for a proven directory; VFS/KB lookup targets consult the index and throw `ENOENT` when missing. */
export async function isCosmosDirectoryTarget(
  target: CosmosProtocolTarget,
  ctx: CosmosRenderContext,
): Promise<boolean> {
  if (target.isDirectory === true) return true;
  if (target.isDirectory === false) return false;
  if (target.kind === "vfs_path" || target.kind === "kb_path") {
    const lookup = await lookupIndexedPath(target, ctx);
    return lookup.kind === "dir";
  }
  throw new CosmosProtocolError("EINVAL", `Unexpected lookup target "${target.href}".`);
}

/** Renders any parsed `cosmos://` target into a scrubbed, clipped, untrusted-framed document. */
export async function renderCosmosTarget(
  target: CosmosProtocolTarget,
  ctx: CosmosRenderContext,
): Promise<CosmosRenderedDocument> {
  if (isCollectionTarget(target)) {
    return renderCollectionTarget(target, ctx);
  }
  switch (target.kind) {
    case "root":
    case "vfs_root": {
      const staticDoc = renderStaticCosmosTarget(target);
      if (staticDoc) return staticDoc;
      throw new CosmosProtocolError("EIO", "Missing static Cosmos document.");
    }
    case "vfs_path":
      return renderVfsPathDoc(target, ctx);
    case "vfs_scope":
    case "vfs_file":
    case "vfs_file_comments":
    case "vfs_file_versions":
      return renderVfsFileTargets(target, ctx);
    case "kb_root":
    case "kb_path":
      return renderKbTargetDoc(target, ctx);
    case "session":
    case "session_transcript":
    case "session_workers":
    case "session_tunnels":
      return renderSessionDetailTargets(target, ctx);
    case "expert":
    case "expert_versions":
    case "expert_version":
    case "resident":
    case "resident_sessions":
    case "resident_versions":
    case "resident_version":
      return renderExpertAndResidentDetails(target, ctx);
    case "skill":
    case "trigger":
    case "events":
    case "workflow":
    case "webhook":
    case "integrations":
    case "spaces":
      return renderAutomationAndDocTargets(target, ctx);
    case "env":
    case "env_builds":
    case "env_versions":
    case "env_daemons":
      return renderEnvDetailTargets(target, ctx);
    case "network":
    case "network_routes":
    case "network_replicas":
    case "network_activity":
    case "project":
    case "group":
    case "group_members":
      return renderNetworkAndOrgDetails(target, ctx);
  }
}

/** Lists directory entries for any directory `cosmos://` target. */
export async function listCosmosDirectory(
  target: CosmosProtocolTarget,
  ctx: CosmosRenderContext,
): Promise<CosmosDirEntry[]> {
  if (
    target.kind === "vfs_scope" ||
    target.kind === "vfs_path" ||
    target.kind === "kb_root" ||
    target.kind === "kb_path"
  ) {
    const lookup = await lookupIndexedPath(target, ctx);
    if (lookup.kind === "file") {
      throw new CosmosProtocolError("ENOTDIR", `Path is a file: ${target.href}`);
    }
    return lookup.entries;
  }
  if (isCollectionTarget(target)) {
    const spec = COLLECTION_SPECS[target.kind];
    const loaded = await spec.load(ctx, target);
    if (loaded.unavailable) {
      throw new CosmosProtocolError("ENOTSUP", `${spec.unavailableDomain} are unavailable.`);
    }
    return filterSafeDirEntries(
      target.href,
      loaded.childIds.map((name) => ({ name, fileType: spec.fileType })),
    ).entries;
  }
  throw new CosmosProtocolError("ENOTDIR", `Target "${target.href}" is not a directory.`);
}
