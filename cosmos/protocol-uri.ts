/**
 * Pure string-based parser and validator for `cosmos://` internal URLs.
 * Shared by the protocol handler and clickable Markdown links without relying on
 * WHATWG `new URL()` pathname/fragment parsing or host runtime imports.
 *
 * @module
 */

import { SINGLE_LINE_DISALLOWED_RE } from "./client-core.ts";
import { CosmosProtocolError } from "./protocol-contract.ts";
import { MAX_RESOURCE_ID_CHARS } from "./tools-shared.ts";
import { MAX_VFS_PATH_CHARS, type CosmosVfsFilesystemId } from "./types/vfs-kb.ts";

/** Canonical list of the 16 top-level `cosmos://` collections covering all 17 read domains. */
export const COSMOS_PROTOCOL_COLLECTIONS = [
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
] as const;

/** Query parameters accepted by `cosmos://sessions`. */
export interface CosmosSessionsQuery {
  space?: string;
  limit?: number;
  includeArchived?: boolean;
  pageToken?: string;
}

/** Query parameters carrying a single positive page/item limit. */
export interface CosmosLimitQuery {
  limit?: number;
}

/** Query parameters carrying an optional space filter. */
export interface CosmosSpaceQuery {
  space?: string;
}

/** Query parameters accepted by `cosmos://experts`. */
export interface CosmosExpertsQuery {
  space?: string;
  pageToken?: string;
}

/** Query parameters carrying an optional pagination token. */
export interface CosmosPageTokenQuery {
  pageToken?: string;
}

/** Query parameters accepted by `cosmos://vfs/<scope>/<path>`. */
export interface CosmosVfsPathQuery {
  version?: string;
  seq?: number;
  comments?: true;
  pageToken?: string;
}

/** Query parameters accepted by `cosmos://events`. */
export interface CosmosEventsQuery {
  source?: string;
  limit?: number;
  pageToken?: string;
}

/** Parsed VFS scope identifying user, org, or space storage. */
export interface CosmosProtocolVfsScope {
  filesystemId: CosmosVfsFilesystemId;
  spaceId: string;
}

/** Discriminated union of all valid `cosmos://` URL targets with canonical `href`. */
export type CosmosProtocolTarget =
  | { kind: "root"; href: string; isDirectory: true }
  | { kind: "sessions"; href: string; isDirectory: boolean; query: CosmosSessionsQuery }
  | { kind: "session"; href: string; id: string; isDirectory: false; query: CosmosLimitQuery }
  | {
      kind: "session_transcript";
      href: string;
      id: string;
      isDirectory: false;
      query: CosmosLimitQuery;
    }
  | {
      kind: "session_workers";
      href: string;
      id: string;
      isDirectory: false;
      query: CosmosLimitQuery;
    }
  | { kind: "session_tunnels"; href: string; id: string; isDirectory: false }
  | { kind: "experts"; href: string; isDirectory: boolean; query: CosmosExpertsQuery }
  | { kind: "expert"; href: string; id: string; isDirectory: false }
  | {
      kind: "expert_versions";
      href: string;
      id: string;
      isDirectory: false;
      query: CosmosLimitQuery;
    }
  | { kind: "expert_version"; href: string; id: string; version: number; isDirectory: false }
  | { kind: "residents"; href: string; isDirectory: boolean; query: CosmosSpaceQuery }
  | { kind: "resident"; href: string; id: string; isDirectory: false }
  | { kind: "resident_sessions"; href: string; id: string; isDirectory: false }
  | {
      kind: "resident_versions";
      href: string;
      id: string;
      isDirectory: false;
      query: CosmosLimitQuery;
    }
  | { kind: "resident_version"; href: string; id: string; version: number; isDirectory: false }
  | { kind: "vfs_root"; href: string; isDirectory: true }
  | { kind: "vfs_spaces"; href: string; isDirectory: true }
  | { kind: "vfs_scope"; href: string; scope: CosmosProtocolVfsScope; isDirectory: true }
  | {
      kind: "vfs_path";
      href: string;
      scope: CosmosProtocolVfsScope;
      path: string;
      isDirectory: "lookup" | false;
      query: CosmosVfsPathQuery;
    }
  | { kind: "vfs_file"; href: string; fileId: string; isDirectory: false }
  | {
      kind: "vfs_file_comments";
      href: string;
      fileId: string;
      isDirectory: false;
      query: CosmosPageTokenQuery;
    }
  | {
      kind: "vfs_file_versions";
      href: string;
      fileId: string;
      isDirectory: false;
      query: CosmosPageTokenQuery;
    }
  | { kind: "kb_root"; href: string; isDirectory: true }
  | { kind: "kb_path"; href: string; path: string; isDirectory: "lookup" }
  | { kind: "skills"; href: string; isDirectory: boolean; query: CosmosSpaceQuery }
  | { kind: "skill"; href: string; id: string; isDirectory: false }
  | { kind: "triggers"; href: string; isDirectory: true }
  | { kind: "trigger"; href: string; id: string; isDirectory: false }
  | { kind: "events"; href: string; isDirectory: false; query: CosmosEventsQuery }
  | { kind: "workflows"; href: string; isDirectory: true }
  | { kind: "workflow"; href: string; id: string; isDirectory: false }
  | { kind: "webhooks"; href: string; isDirectory: true }
  | { kind: "webhook"; href: string; id: string; isDirectory: false }
  | { kind: "integrations"; href: string; isDirectory: false }
  | { kind: "envs"; href: string; isDirectory: boolean; query: CosmosSpaceQuery }
  | { kind: "env"; href: string; id: string; isDirectory: false }
  | { kind: "env_builds"; href: string; id: string; isDirectory: false }
  | { kind: "env_versions"; href: string; id: string; isDirectory: false }
  | { kind: "env_daemons"; href: string; id: string; isDirectory: false }
  | { kind: "networks"; href: string; isDirectory: true }
  | { kind: "network"; href: string; id: string; isDirectory: false }
  | { kind: "network_routes"; href: string; id: string; isDirectory: false }
  | { kind: "network_replicas"; href: string; id: string; isDirectory: false }
  | { kind: "network_activity"; href: string; id: string; isDirectory: false }
  | { kind: "spaces"; href: string; isDirectory: false }
  | { kind: "projects"; href: string; isDirectory: true }
  | { kind: "project"; href: string; id: string; isDirectory: false }
  | { kind: "groups"; href: string; isDirectory: true }
  | { kind: "group"; href: string; id: string; isDirectory: false }
  | { kind: "group_members"; href: string; id: string; isDirectory: false };

interface QueryValues {
  space: string;
  source: string;
  version: string;
  seq: number;
  limit: number;
  includeArchived: boolean;
  comments: true;
  pageToken: string;
}

type QueryKey = keyof QueryValues;

type PlainDocKind =
  | "session_tunnels"
  | "expert"
  | "resident"
  | "resident_sessions"
  | "skill"
  | "trigger"
  | "workflow"
  | "webhook"
  | "env"
  | "env_builds"
  | "env_versions"
  | "env_daemons"
  | "network"
  | "network_routes"
  | "network_replicas"
  | "network_activity"
  | "project"
  | "group"
  | "group_members";

type LimitDocKind =
  "session" | "session_transcript" | "session_workers" | "expert_versions" | "resident_versions";

const COSMOS_SCHEME_PREFIX_RE = /^cosmos:\/\//i;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const CANONICAL_POSITIVE_INT_RE = /^[1-9]\d*$/;
const CANONICAL_NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;

const ID_LABELS: Readonly<Record<string, string>> = {
  sessions: "session id",
  experts: "expert id",
  residents: "resident id",
  skills: "skill id",
  triggers: "trigger id",
  workflows: "workflow id",
  webhooks: "webhook id",
  envs: "environment id",
  networks: "network id",
  projects: "project id",
  groups: "group id",
};

const PLAIN_DOCS = new Map<string, PlainDocKind>([
  ["sessions/tunnels", "session_tunnels"],
  ["experts", "expert"],
  ["residents", "resident"],
  ["residents/sessions", "resident_sessions"],
  ["skills", "skill"],
  ["triggers", "trigger"],
  ["workflows", "workflow"],
  ["webhooks", "webhook"],
  ["envs", "env"],
  ["envs/builds", "env_builds"],
  ["envs/versions", "env_versions"],
  ["envs/daemons", "env_daemons"],
  ["networks", "network"],
  ["networks/routes", "network_routes"],
  ["networks/replicas", "network_replicas"],
  ["networks/activity", "network_activity"],
  ["projects", "project"],
  ["groups", "group"],
  ["groups/members", "group_members"],
]);

const LIMIT_DOCS = new Map<string, LimitDocKind>([
  ["sessions", "session"],
  ["sessions/transcript", "session_transcript"],
  ["sessions/workers", "session_workers"],
  ["experts/versions", "expert_versions"],
  ["residents/versions", "resident_versions"],
]);

function invalidUrl(reason: string): CosmosProtocolError {
  return new CosmosProtocolError("EINVAL", `Invalid cosmos:// URL: ${reason}`);
}

function decodeOnce(raw: string, label: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw invalidUrl(`malformed percent-encoding in ${label}`);
  }
}

function validatePathSegment(rawSegment: string): string {
  if (rawSegment.length === 0) {
    throw invalidUrl("empty path segment");
  }
  const decoded = decodeOnce(rawSegment, "path segment");
  if (decoded === "." || decoded === "..") {
    throw invalidUrl("path traversal segment is not allowed");
  }
  if (decoded.includes("/") || decoded.includes("\\")) {
    throw invalidUrl("path separator inside segment is not allowed");
  }
  if (SINGLE_LINE_DISALLOWED_RE.test(decoded)) {
    throw invalidUrl("control or disallowed character in path segment");
  }
  return decoded;
}

function validateId(segment: string, label: string): string {
  if (segment.length > MAX_RESOURCE_ID_CHARS) {
    throw invalidUrl(`${label} exceeds ${MAX_RESOURCE_ID_CHARS} characters`);
  }
  return segment;
}

function validateRelativePath(segments: readonly string[]): string {
  const joined = segments.join("/");
  if (joined.length > MAX_VFS_PATH_CHARS) {
    throw invalidUrl(`path exceeds ${MAX_VFS_PATH_CHARS} characters`);
  }
  if (WINDOWS_DRIVE_RE.test(joined)) {
    throw invalidUrl("Windows drive prefix is not allowed");
  }
  return joined;
}

function parseNonEmpty(raw: string, label: string): string {
  if (raw.length === 0) {
    throw invalidUrl(`${label} must be non-empty`);
  }
  return raw;
}

function parsePositiveSafeInt(raw: string, label: string): number {
  if (!CANONICAL_POSITIVE_INT_RE.test(raw)) {
    throw invalidUrl(`${label} must be a canonical positive integer`);
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num)) {
    throw invalidUrl(`${label} must be a positive safe integer`);
  }
  return num;
}

function parseNonNegativeSafeInt(raw: string, label: string): number {
  if (!CANONICAL_NON_NEGATIVE_INT_RE.test(raw)) {
    throw invalidUrl(`${label} must be a canonical non-negative integer`);
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num)) {
    throw invalidUrl(`${label} must be a non-negative safe integer`);
  }
  return num;
}

function parseBooleanLiteral(raw: string, label: string): boolean {
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw invalidUrl(`${label} must be "true" or "false"`);
}

function parseTrueLiteral(raw: string, label: string): true {
  if (raw === "true") return true;
  throw invalidUrl(`${label} must be "true"`);
}

const QUERY_PARSERS: { readonly [K in QueryKey]: (raw: string, label: string) => QueryValues[K] } =
  {
    space: parseNonEmpty,
    source: parseNonEmpty,
    version: parseNonEmpty,
    seq: parsePositiveSafeInt,
    limit: parsePositiveSafeInt,
    includeArchived: parseBooleanLiteral,
    comments: parseTrueLiteral,
    pageToken: parseNonEmpty,
  };

function setQueryValue<K extends QueryKey>(out: Partial<QueryValues>, key: K, raw: string): void {
  out[key] = QUERY_PARSERS[key](raw, `query parameter "${key}"`);
}

function parseQueryMap(rawQuery: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (rawQuery === undefined) {
    return map;
  }
  if (rawQuery.length === 0) {
    throw invalidUrl("empty query string");
  }
  for (const pair of rawQuery.split("&")) {
    if (pair.length === 0) {
      throw invalidUrl("empty query parameter");
    }
    const eqIndex = pair.indexOf("=");
    if (eqIndex === -1) {
      throw invalidUrl("query parameter must use key=value syntax");
    }
    const key = decodeOnce(pair.slice(0, eqIndex), "query key");
    const value = decodeOnce(pair.slice(eqIndex + 1), "query value");
    if (key.length === 0) {
      throw invalidUrl("empty query key");
    }
    if (SINGLE_LINE_DISALLOWED_RE.test(key) || SINGLE_LINE_DISALLOWED_RE.test(value)) {
      throw invalidUrl("control or disallowed character in query parameter");
    }
    if (map.has(key)) {
      throw invalidUrl(`duplicate query parameter "${key}"`);
    }
    map.set(key, value);
  }
  return map;
}

function parseQuery<K extends QueryKey>(
  query: Map<string, string>,
  allowed: readonly K[],
): Partial<Pick<QueryValues, K>> {
  const allowedSet = new Set<string>(allowed);
  for (const key of query.keys()) {
    if (!allowedSet.has(key)) {
      throw invalidUrl(`unsupported query parameter "${key}"`);
    }
  }
  const out: Partial<Pick<QueryValues, K>> = {};
  for (const key of allowed) {
    const raw = query.get(key);
    if (raw !== undefined) {
      setQueryValue(out, key, raw);
    }
  }
  return out;
}

function canonicalHref(segments: readonly string[], query: object = {}): string {
  const base = `cosmos://${segments.map(encodeURIComponent).join("/")}`;
  const parts: string[] = [];
  for (const [key, value] of Object.entries(query)) {
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
    }
  }
  return parts.length === 0 ? base : `${base}?${parts.join("&")}`;
}

function parseVfsFileRoute(rest: string[], query: Map<string, string>): CosmosProtocolTarget {
  if (rest.length < 2) {
    throw invalidUrl("vfs/file requires a file id");
  }
  const fileId = validateId(rest[1] ?? "", "file id");
  if (rest.length === 2) {
    parseQuery(query, []);
    return {
      kind: "vfs_file",
      href: canonicalHref(["vfs", "file", fileId]),
      fileId,
      isDirectory: false,
    };
  }
  if (rest.length === 3 && (rest[2] === "comments" || rest[2] === "versions")) {
    const parsed = parseQuery(query, ["pageToken"]);
    return {
      kind: rest[2] === "comments" ? "vfs_file_comments" : "vfs_file_versions",
      href: canonicalHref(["vfs", "file", fileId, rest[2]], parsed),
      fileId,
      isDirectory: false,
      query: parsed,
    };
  }
  throw invalidUrl("unknown vfs/file route");
}

function parseVfsRoute(rest: string[], query: Map<string, string>): CosmosProtocolTarget {
  if (rest.length === 0) {
    parseQuery(query, []);
    return { kind: "vfs_root", href: "cosmos://vfs", isDirectory: true };
  }
  const head = rest[0];
  if (head === "file") {
    return parseVfsFileRoute(rest, query);
  }
  let scope: CosmosProtocolVfsScope;
  let prefix: string[];
  let pathSegments: string[];
  if (head === "user" || head === "org") {
    scope = { filesystemId: head, spaceId: "" };
    prefix = ["vfs", head];
    pathSegments = rest.slice(1);
  } else if (head === "space") {
    if (rest.length === 1) {
      parseQuery(query, []);
      return { kind: "vfs_spaces", href: "cosmos://vfs/space", isDirectory: true };
    }
    const spaceId = validateId(rest[1] ?? "", "space id");
    scope = { filesystemId: "space", spaceId };
    prefix = ["vfs", "space", spaceId];
    pathSegments = rest.slice(2);
  } else {
    throw invalidUrl("unknown vfs scope");
  }

  if (pathSegments.length === 0) {
    parseQuery(query, []);
    return { kind: "vfs_scope", href: canonicalHref(prefix), scope, isDirectory: true };
  }
  const relPath = validateRelativePath(pathSegments);
  const parsed = parseQuery(query, ["version", "seq", "comments", "pageToken"]);
  if (parsed.seq !== undefined && parsed.version === undefined) {
    throw invalidUrl('query parameter "seq" requires "version"');
  }
  if (parsed.comments === true && (parsed.version !== undefined || parsed.seq !== undefined)) {
    throw invalidUrl('query parameter "comments" is incompatible with "version" and "seq"');
  }
  if (parsed.pageToken !== undefined && parsed.comments !== true) {
    throw invalidUrl('query parameter "pageToken" on a VFS path requires "comments=true"');
  }
  return {
    kind: "vfs_path",
    href: canonicalHref([...prefix, ...pathSegments], parsed),
    scope,
    path: relPath,
    isDirectory: query.size === 0 ? "lookup" : false,
    query: parsed,
  };
}

function parseKbRoute(rest: string[], query: Map<string, string>): CosmosProtocolTarget {
  parseQuery(query, []);
  if (rest.length === 0) {
    return { kind: "kb_root", href: "cosmos://kb", isDirectory: true };
  }
  return {
    kind: "kb_path",
    href: canonicalHref(["kb", ...rest]),
    path: validateRelativePath(rest),
    isDirectory: "lookup",
  };
}

function parseItemRoute(
  collection: string,
  rest: string[],
  query: Map<string, string>,
): CosmosProtocolTarget {
  const id = validateId(rest[0] ?? "", ID_LABELS[collection] ?? `${collection} id`);
  if (rest.length === 3 && rest[1] === "versions") {
    if (collection === "experts" || collection === "residents") {
      parseQuery(query, []);
      const version = parseNonNegativeSafeInt(
        rest[2] ?? "",
        collection === "experts" ? "expert version" : "resident version",
      );
      return {
        kind: collection === "experts" ? "expert_version" : "resident_version",
        href: canonicalHref([collection, id, "versions", String(version)]),
        id,
        version,
        isDirectory: false,
      };
    }
    throw invalidUrl(`unknown ${collection} route`);
  }
  if (rest.length > 2) {
    throw invalidUrl(`unknown ${collection} route`);
  }
  const routeKey = rest.length === 1 ? collection : `${collection}/${rest[1] ?? ""}`;
  const segs = rest.length === 1 ? [collection, id] : [collection, id, rest[1] ?? ""];
  const plainKind = PLAIN_DOCS.get(routeKey);
  if (plainKind !== undefined) {
    parseQuery(query, []);
    return { kind: plainKind, href: canonicalHref(segs), id, isDirectory: false };
  }
  const limitKind = LIMIT_DOCS.get(routeKey);
  if (limitKind !== undefined) {
    const parsed = parseQuery(query, ["limit"]);
    return {
      kind: limitKind,
      href: canonicalHref(segs, parsed),
      id,
      isDirectory: false,
      query: parsed,
    };
  }
  throw invalidUrl(`unknown ${collection} route`);
}

function parseCollectionRoot(collection: string, query: Map<string, string>): CosmosProtocolTarget {
  switch (collection) {
    case "sessions": {
      const parsed = parseQuery(query, ["space", "limit", "includeArchived", "pageToken"]);
      return {
        kind: "sessions",
        href: canonicalHref(["sessions"], parsed),
        isDirectory: query.size === 0,
        query: parsed,
      };
    }
    case "experts": {
      const parsed = parseQuery(query, ["space", "pageToken"]);
      return {
        kind: "experts",
        href: canonicalHref(["experts"], parsed),
        isDirectory: query.size === 0,
        query: parsed,
      };
    }
    case "residents":
    case "skills":
    case "envs": {
      const parsed = parseQuery(query, ["space"]);
      return {
        kind: collection,
        href: canonicalHref([collection], parsed),
        isDirectory: query.size === 0,
        query: parsed,
      };
    }
    case "events": {
      const parsed = parseQuery(query, ["source", "limit", "pageToken"]);
      return {
        kind: "events",
        href: canonicalHref(["events"], parsed),
        isDirectory: false,
        query: parsed,
      };
    }
    case "triggers":
    case "workflows":
    case "webhooks":
    case "networks":
    case "projects":
    case "groups":
      parseQuery(query, []);
      return { kind: collection, href: `cosmos://${collection}`, isDirectory: true };
    case "integrations":
    case "spaces":
      parseQuery(query, []);
      return { kind: collection, href: `cosmos://${collection}`, isDirectory: false };
    default:
      throw new CosmosProtocolError("ENOENT", `Unknown cosmos:// collection "${collection}".`);
  }
}

/**
 * Parses and strictly validates a raw `cosmos://` href string against the canonical URI
 * table and typed query grammar. Throws `CosmosProtocolError("ENOENT", ...)` for a
 * well-formed URL naming an unknown top-level collection, and
 * `CosmosProtocolError("EINVAL", ...)` for all other syntax, path, or query errors.
 */
export function parseCosmosProtocolHref(rawHref: string): CosmosProtocolTarget {
  if (typeof rawHref !== "string" || !COSMOS_SCHEME_PREFIX_RE.test(rawHref)) {
    throw invalidUrl("URL must start with cosmos://");
  }
  if (!rawHref.isWellFormed()) {
    throw invalidUrl("lone surrogate in URL");
  }
  if (rawHref.includes("#")) {
    throw invalidUrl("fragments (#) are not allowed");
  }
  if (rawHref.includes("\\")) {
    throw invalidUrl("backslashes are not allowed");
  }
  if (SINGLE_LINE_DISALLOWED_RE.test(rawHref)) {
    throw invalidUrl("control or disallowed character in URL");
  }

  const afterScheme = rawHref.slice("cosmos://".length);
  const queryStart = afterScheme.indexOf("?");
  const rawPathPart = queryStart === -1 ? afterScheme : afterScheme.slice(0, queryStart);
  const rawQueryPart = queryStart === -1 ? undefined : afterScheme.slice(queryStart + 1);

  const trimmedPath = rawPathPart.endsWith("/") ? rawPathPart.slice(0, -1) : rawPathPart;
  const query = parseQueryMap(rawQueryPart);
  if (trimmedPath.length === 0) {
    parseQuery(query, []);
    return { kind: "root", href: "cosmos://", isDirectory: true };
  }

  const segments = trimmedPath.split("/").map(validatePathSegment);
  const collection = segments[0];
  if (collection === undefined) {
    throw invalidUrl("empty collection");
  }
  if (WINDOWS_DRIVE_RE.test(collection)) {
    throw invalidUrl("Windows drive prefix is not allowed");
  }
  const rest = segments.slice(1);

  if (collection === "vfs") {
    return parseVfsRoute(rest, query);
  }
  if (collection === "kb") {
    return parseKbRoute(rest, query);
  }
  if (rest.length === 0) {
    return parseCollectionRoot(collection, query);
  }
  if (collection === "events" || collection === "integrations" || collection === "spaces") {
    throw invalidUrl(`${collection} does not accept child segments`);
  }
  if (Object.hasOwn(ID_LABELS, collection)) {
    return parseItemRoute(collection, rest, query);
  }
  throw new CosmosProtocolError("ENOENT", `Unknown cosmos:// collection "${collection}".`);
}
