/**
 * @module cosmos/ux
 * UX helpers over `cosmos/ui-core`: grapheme display width measurement, attached composer shape,
 * `cosmos:` link parsing/routing, working message helpers, and hub shortcut registration/conflict checks.
 */

import type {
  ComposerChromeContext as HostComposerChromeContext,
  ComposerRowContext as HostComposerRowContext,
  ComposerShape,
  ExtensionAPI,
  ExtensionUIContext,
  KeyId,
  LinkActivateEvent,
  ShortcutConflict,
} from "@oh-my-pi/pi-coding-agent";
import { SINGLE_LINE_DISALLOWED_RE } from "./client-core.ts";
import { cleanOneLine } from "./format.ts";
import {
  isInteractiveTuiMainSession,
  type CosmosExtensionContextLike,
  type CosmosExtensionUiLike,
} from "./guards.ts";
import { CosmosProtocolError } from "./protocol-contract.ts";
import { parseCosmosProtocolHref } from "./protocol-uri.ts";
import type { CosmosProtocolTarget } from "./protocol-uri.ts";
import type { CosmosSettings } from "./settings.ts";
import { COSMOS_AGENT_STATUSES } from "./types.ts";
import { MAX_VFS_PATH_CHARS } from "./types/vfs-kb.ts";
import {
  formatCosmosFooterStatus,
  resolveCosmosAdvisorLabel,
  stripTerminalEscapes,
  type CosmosAttachmentState,
} from "./ui-core.ts";

/** Composer shape and fallback widget ID used when a Cosmos session is attached. */
export const COSMOS_ATTACHED_SHAPE_ID = "cosmos-attached";
const COSMOS_ATTACHED_SHAPE_LABEL = "Cosmos Attached";
/** URI scheme handled by {@link parseCosmosLinkUrl} and {@link createCosmosLinkActivateHandler}. */
export const COSMOS_LINK_SCHEME = "cosmos";

const ZERO_WIDTH_RE = /[\p{Mn}\p{Me}\p{Cf}]/u;
const EMOJI_PRESENTATION_RE = /\p{Emoji_Presentation}/u;
const EXTENDED_PICTOGRAPHIC_RE = /\p{Extended_Pictographic}/u;
const COSMOS_PROTOCOL_PREFIX_RE = /^cosmos:\/\//i;
const COSMOS_LINK_RE = /^cosmos:([a-z]+)\/([A-Za-z0-9._:@-]{1,128})$/;
const COSMOS_VFS_LINK_RE = /^cosmos:vfs\/(user|org|space)\/([A-Za-z0-9._:@-]{1,128})\/([^\s]+)$/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const HUB_SHORTCUT_MODIFIERS: Readonly<Record<string, true>> = {
  ctrl: true,
  shift: true,
  alt: true,
  super: true,
};
const HUB_SHORTCUT_KEY_RE =
  /^(?:[!#-~]|f(?:[1-9]|1[0-2])|esc|escape|enter|return|tab|space|backspace|delete|insert|clear|home|end|pageup|pagedown|up|down|left|right)$/;

const GRAPHEME_SEGMENTER = new Intl.Segmenter(undefined, { granularity: "grapheme" });

export type CosmosUxUiLike = CosmosExtensionUiLike &
  Partial<Pick<ExtensionUIContext, "composer" | "setWidget" | "setWorkingMessage">>;

export interface CosmosUxContextLike extends CosmosExtensionContextLike {
  ui?: CosmosUxUiLike;
}

const COSMOS_ID_LINK_KINDS = [
  "session",
  "expert",
  "skill",
  "trigger",
  "workflow",
  "webhook",
  "project",
  "group",
  "network",
  "env",
] as const;

type CosmosIdLinkKind = (typeof COSMOS_ID_LINK_KINDS)[number];

export type CosmosParsedLink =
  | {
      kind: CosmosIdLinkKind;
      id: string;
    }
  | {
      kind: "vfs";
      scope: "user" | "org" | "space";
      spaceId?: string;
      path: string;
    };

export type CosmosLinkActivateEventLike = LinkActivateEvent;

export interface CosmosLinkInspectors {
  inspectSession: (agentId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectExpert: (expertId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectSkill: (skillId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectEventSource: (eventSourceId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectWorkflow: (workflowId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectWebhook: (webhookId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectProject: (projectId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectGroup: (groupId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectNetwork: (networkId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectEnvironment: (envId: string, ctx: CosmosExtensionContextLike) => Promise<void>;
  inspectVfsFile: (
    target: {
      readonly scope: "user" | "org" | "space";
      readonly spaceId?: string;
      readonly path: string;
    },
    ctx: CosmosExtensionContextLike,
  ) => Promise<void>;
}

export type CosmosShortcutConflict = ShortcutConflict;

export type CosmosShortcutApiLike = Partial<
  Pick<ExtensionAPI, "registerShortcut" | "getShortcutConflict">
>;

export interface CosmosShortcutConflictCheck {
  shortcut: string;
  conflict: CosmosShortcutConflict | undefined;
  warning: string | undefined;
}

function isWideCodePoint(cp: number): boolean {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    cp === 0x2329 ||
    cp === 0x232a ||
    (cp >= 0x2e80 && cp <= 0xa4cf && cp !== 0x303f) ||
    (cp >= 0xa960 && cp <= 0xa97f) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe10 && cp <= 0xfe19) ||
    (cp >= 0xfe30 && cp <= 0xfe6f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f000 && cp <= 0x1f02f) ||
    (cp >= 0x1f1e6 && cp <= 0x1f1ff) ||
    (cp >= 0x1f300 && cp <= 0x1f64f) ||
    (cp >= 0x1f680 && cp <= 0x1f6ff) ||
    (cp >= 0x1f900 && cp <= 0x1f9ff) ||
    (cp >= 0x1fa00 && cp <= 0x1faff) ||
    (cp >= 0x20000 && cp <= 0x2fffd) ||
    (cp >= 0x30000 && cp <= 0x3fffd)
  );
}

// shortcut: pure-JS wcwidth subset instead of full Unicode EAW tables; upgrade if rare BMP symbols misalign.
function charDisplayWidth(codePoint: number): number {
  if (!Number.isInteger(codePoint) || codePoint < 0 || codePoint > 0x10ffff) return 0;
  if (codePoint >= 0x20 && codePoint <= 0x7e) return 1;
  if (codePoint < 0x20 || (codePoint >= 0x7f && codePoint < 0xa0)) return 0;
  if (
    codePoint === 0x200b ||
    codePoint === 0x200c ||
    codePoint === 0x200d ||
    codePoint === 0x2060 ||
    codePoint === 0xfeff ||
    (codePoint >= 0xfe00 && codePoint <= 0xfe0f) ||
    (codePoint >= 0xe0100 && codePoint <= 0xe01ef) ||
    (codePoint >= 0x1f3fb && codePoint <= 0x1f3ff)
  ) {
    return 0;
  }
  const ch = String.fromCodePoint(codePoint);
  if (ZERO_WIDTH_RE.test(ch)) return 0;
  if (isWideCodePoint(codePoint) || EMOJI_PRESENTATION_RE.test(ch)) return 2;
  return 1;
}

function startsWithRegionalIndicatorPair(segment: string): boolean {
  if (segment.length < 4) return false;
  const first = segment.codePointAt(0);
  const second = segment.codePointAt(2);
  return (
    first !== undefined &&
    first >= 0x1f1e6 &&
    first <= 0x1f1ff &&
    second !== undefined &&
    second >= 0x1f1e6 &&
    second <= 0x1f1ff
  );
}

/** Returns terminal cell width (0, 1, or 2) for a single grapheme cluster. */
export function graphemeDisplayWidth(segment: string): number {
  if (segment.length === 0) return 0;
  if (startsWithRegionalIndicatorPair(segment)) return 2;
  if (segment.includes("\u20e3")) return 2;
  if (segment.includes("\ufe0f") && EXTENDED_PICTOGRAPHIC_RE.test(segment)) return 2;
  let width = 0;
  for (const ch of segment) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    const w = charDisplayWidth(cp);
    if (w > width) width = w;
  }
  return width;
}

/** Strips terminal escape sequences and returns total rendered column width across grapheme clusters. */
export function measureDisplayWidth(text: string): number {
  const clean = stripTerminalEscapes(text);
  let total = 0;
  for (const { segment } of GRAPHEME_SEGMENTER.segment(clean)) {
    total += graphemeDisplayWidth(segment);
  }
  return total;
}

function truncateToDisplayWidth(text: string, maxWidth: number): string {
  const budget = Math.floor(maxWidth);
  if (budget <= 0) return "";
  const clean = stripTerminalEscapes(text);
  if (measureDisplayWidth(clean) <= budget) return clean;
  if (budget === 1) return "…";
  const target = budget - 1;
  let used = 0;
  let out = "";
  for (const { segment } of GRAPHEME_SEGMENTER.segment(clean)) {
    const w = graphemeDisplayWidth(segment);
    if (used + w > target) break;
    out += segment;
    used += w;
  }
  return `${out}…`;
}

function formatAttachedTopLabel(attachment: CosmosAttachmentState | null): string {
  if (!attachment) return "Cosmos: Attached";
  const advisor = resolveCosmosAdvisorLabel(attachment);
  const status = attachment.lastStatus
    ? COSMOS_AGENT_STATUSES.some((s) => s === attachment.lastStatus)
      ? attachment.lastStatus
      : "UNKNOWN"
    : "ATTACHED";
  return `Cosmos: ${advisor} · ${status}`;
}

function renderBottomBorder(cx: HostComposerChromeContext): string {
  const width = Math.max(0, Math.floor(cx.width));
  if (width <= 0) return "";
  const g = cx.box;
  if (width === 1) return cx.border(g.horizontal);
  return cx.border(g.bottomLeft + g.horizontal.repeat(width - 2) + g.bottomRight);
}

/** Builds the custom OMP composer frame displaying the currently attached Cosmos advisor and status. */
export function createCosmosAttachedComposerShape(
  getAttachment: () => CosmosAttachmentState | null,
): ComposerShape & { readonly label: string } {
  return {
    id: COSMOS_ATTACHED_SHAPE_ID,
    label: COSMOS_ATTACHED_SHAPE_LABEL,
    description: "Highlighted frame showing the currently attached Augment Cosmos session",
    bottomBar: "full",
    sideBorders: true,
    paddingX: 1,
    sideWidth(paddingX: number): number {
      return paddingX + 1;
    },
    top(cx: HostComposerChromeContext): string {
      const width = Math.max(0, Math.floor(cx.width));
      if (width <= 0) return "";
      const g = cx.box;
      if (width === 1) return cx.border(g.horizontal);
      const innerWidth = width - 2;
      if (innerWidth <= 2) {
        return cx.border(g.topLeft + g.horizontal.repeat(innerWidth) + g.topRight);
      }
      const baseLabel = formatAttachedTopLabel(getAttachment());
      const leadCount = innerWidth >= 6 ? 1 : 0;
      const maxLabelCells = innerWidth - leadCount;
      const paddedLabel = ` ${baseLabel} `;
      const label =
        measureDisplayWidth(paddedLabel) <= maxLabelCells
          ? paddedLabel
          : truncateToDisplayWidth(baseLabel, maxLabelCells);
      const trailCount = Math.max(0, innerWidth - leadCount - measureDisplayWidth(label));
      return (
        cx.border(g.topLeft + g.horizontal.repeat(leadCount)) +
        cx.accent(label) +
        cx.border(g.horizontal.repeat(trailCount) + g.topRight)
      );
    },
    row(cx: HostComposerRowContext): string[] {
      const g = cx.box;
      const width = Math.max(0, Math.floor(cx.width));
      if (width === 0) return [""];
      const padX = Math.max(0, Math.floor(cx.paddingX));
      if (cx.last && cx.imeSafeCursorTail) {
        if (width === 1) return [cx.border(g.vertical)];
        const leftPad = Math.min(padX, Math.max(0, width - 2));
        return [cx.border(g.vertical + " ".repeat(leftPad)) + cx.text];
      }
      if (width === 1) {
        return [cx.border(g.vertical)];
      }
      if (width >= 4) {
        const rightCells = Math.max(1, padX + 1 - Math.max(0, Math.floor(cx.overflow)));
        const left = cx.border(g.vertical + " ".repeat(padX));
        const right = cx.border(" ".repeat(Math.max(0, rightCells - 1)) + g.vertical);
        return [left + cx.text + cx.pad + right];
      }
      const maxChrome = Math.max(
        0,
        width - measureDisplayWidth(cx.text) - measureDisplayWidth(cx.pad),
      );
      const borderBudget = Math.min(2, maxChrome);
      const leftBorder = borderBudget >= 1 ? g.vertical : "";
      const rightBorder = borderBudget >= 2 ? g.vertical : "";
      const spare = Math.max(0, maxChrome - borderBudget);
      const leftPad = Math.min(padX, spare);
      const desiredRightPad = Math.max(0, padX - cx.overflow);
      const rightPad = Math.min(desiredRightPad, Math.max(0, spare - leftPad));
      const left = cx.border(leftBorder + " ".repeat(leftPad));
      const right = cx.border(" ".repeat(rightPad) + rightBorder);
      return [left + cx.text + cx.pad + right];
    },
    bottom(cx: HostComposerChromeContext): string {
      return renderBottomBorder(cx);
    },
  };
}

export interface CosmosComposerCueState {
  shapeActive: boolean;
}

/**
 * Activates or clears the attached-session composer shape (or an `aboveEditor` widget fallback
 * when `ui.composer.setShape` is unavailable).
 */
export function syncAttachedComposerCue(
  ctx: CosmosUxContextLike | undefined,
  attachment: CosmosAttachmentState | null,
  state?: CosmosComposerCueState,
): void {
  const ui = ctx?.ui;
  if (!ui) return;
  if (attachment?.agentId) {
    if (typeof ui.composer?.setShape === "function") {
      ui.composer.setShape(COSMOS_ATTACHED_SHAPE_ID);
      if (state) state.shapeActive = true;
      ui.setWidget?.(COSMOS_ATTACHED_SHAPE_ID, undefined);
      return;
    }
    if (state) state.shapeActive = false;
    ui.setWidget?.(
      COSMOS_ATTACHED_SHAPE_ID,
      [formatCosmosFooterStatus(attachment) ?? "Cosmos: Attached"],
      { placement: "aboveEditor" },
    );
    return;
  }
  if (!state || state.shapeActive) {
    ui.composer?.setShape?.(undefined);
    if (state) state.shapeActive = false;
  }
  ui.setWidget?.(COSMOS_ATTACHED_SHAPE_ID, undefined);
}

export function setCosmosWorkingMessage(ctx: CosmosUxContextLike | undefined, text: string): void {
  ctx?.ui?.setWorkingMessage?.(text);
}

export function clearCosmosWorkingMessage(ctx: CosmosUxContextLike | undefined): void {
  ctx?.ui?.setWorkingMessage?.();
}

function isValidVfsLinkPath(decodedPath: string): boolean {
  if (decodedPath.length === 0 || decodedPath.length > MAX_VFS_PATH_CHARS) return false;
  if (SINGLE_LINE_DISALLOWED_RE.test(decodedPath)) return false;
  if (
    decodedPath.startsWith("/") ||
    decodedPath.includes("\\") ||
    WINDOWS_DRIVE_RE.test(decodedPath)
  ) {
    return false;
  }
  const segments = decodedPath.split("/");
  for (const segment of segments) {
    if (segment.length === 0 || segment === "." || segment === "..") return false;
  }
  return true;
}

function parseCosmosProtocolLink(rawUrl: string): CosmosParsedLink | null {
  if (rawUrl.includes("?")) return null;
  let target: CosmosProtocolTarget;
  try {
    target = parseCosmosProtocolHref(rawUrl);
  } catch (err) {
    if (err instanceof CosmosProtocolError) return null;
    throw err;
  }
  if (target.kind === "vfs_path") {
    return {
      kind: "vfs",
      scope: target.scope.filesystemId,
      ...(target.scope.filesystemId === "space" ? { spaceId: target.scope.spaceId } : {}),
      path: target.path,
    };
  }
  if (!("id" in target)) return null;
  const kind = COSMOS_ID_LINK_KINDS.find((candidate) => candidate === target.kind);
  return kind ? { kind, id: target.id } : null;
}

/**
 * Parses and validates a `cosmos:<kind>/<id>`, `cosmos:vfs/<scope>/<spaceId|->/<encodedPath>`,
 * or single-resource `cosmos://` URL.
 * Rejects control/single-line disallowed chars, path traversal segments, drive prefixes,
 * malformed percent-encoding, collections, index documents, sub-resources, and queries.
 */
export function parseCosmosLinkUrl(rawUrl: string): CosmosParsedLink | null {
  if (typeof rawUrl !== "string" || SINGLE_LINE_DISALLOWED_RE.test(rawUrl)) {
    return null;
  }
  if (COSMOS_PROTOCOL_PREFIX_RE.test(rawUrl)) {
    return parseCosmosProtocolLink(rawUrl);
  }
  const idMatch = COSMOS_LINK_RE.exec(rawUrl);
  if (idMatch) {
    const rawKind = idMatch[1];
    const id = idMatch[2];
    const kind = COSMOS_ID_LINK_KINDS.find((k) => k === rawKind);
    if (!kind || !id) return null;
    if (id === "." || id === ".." || id.includes("..")) return null;
    return { kind, id };
  }
  const vfsMatch = COSMOS_VFS_LINK_RE.exec(rawUrl);
  if (!vfsMatch) return null;
  const rawScope = vfsMatch[1];
  const rawSpaceId = vfsMatch[2];
  const rawPath = vfsMatch[3];
  if (
    (rawScope !== "user" && rawScope !== "org" && rawScope !== "space") ||
    !rawSpaceId ||
    !rawPath
  ) {
    return null;
  }
  if (rawScope === "space") {
    if (
      rawSpaceId === "-" ||
      rawSpaceId === "." ||
      rawSpaceId === ".." ||
      rawSpaceId.includes("..")
    ) {
      return null;
    }
  } else if (rawSpaceId !== "-") {
    return null;
  }
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  if (!isValidVfsLinkPath(decodedPath)) return null;
  return {
    kind: "vfs",
    scope: rawScope,
    ...(rawScope === "space" ? { spaceId: rawSpaceId } : {}),
    path: decodedPath,
  };
}

const LINK_INSPECTOR_KEYS = {
  session: "inspectSession",
  expert: "inspectExpert",
  skill: "inspectSkill",
  trigger: "inspectEventSource",
  workflow: "inspectWorkflow",
  webhook: "inspectWebhook",
  project: "inspectProject",
  group: "inspectGroup",
  network: "inspectNetwork",
  env: "inspectEnvironment",
} as const satisfies Record<CosmosIdLinkKind, keyof Omit<CosmosLinkInspectors, "inspectVfsFile">>;

/** Returns a link-activation handler that dispatches valid `cosmos:` links only in interactive TUI main sessions. */
export function createCosmosLinkActivateHandler(
  inspectors: CosmosLinkInspectors,
): (ev: CosmosLinkActivateEventLike, ctx: CosmosExtensionContextLike) => Promise<void> {
  return async (ev, ctx) => {
    if (ev.scheme !== COSMOS_LINK_SCHEME) return;
    if (!isInteractiveTuiMainSession(ctx)) return;
    const parsed = parseCosmosLinkUrl(ev.url);
    if (!parsed) {
      ctx.ui?.notify?.("Unsupported or invalid Cosmos link.", "warning");
      return;
    }
    if (parsed.kind === "vfs") {
      await inspectors.inspectVfsFile(
        {
          scope: parsed.scope,
          ...(parsed.spaceId !== undefined ? { spaceId: parsed.spaceId } : {}),
          path: parsed.path,
        },
        ctx,
      );
      return;
    }
    const key = LINK_INSPECTOR_KEYS[parsed.kind];
    await inspectors[key](parsed.id, ctx);
  };
}

/** Normalizes and validates a hub shortcut chord (e.g. `ctrl+shift+c`), returning `undefined` for invalid syntax or duplicate modifiers. */
export function parseHubShortcut(raw: string): KeyId | undefined {
  const normalized = raw.trim().toLowerCase();
  if (normalized.length === 0) return undefined;
  if (normalized === "+") return "+";
  let modPart = "";
  let keyPart: string;
  if (normalized.endsWith("++")) {
    modPart = normalized.slice(0, -2);
    if (modPart.length === 0) return undefined;
    keyPart = "+";
  } else {
    const lastPlus = normalized.lastIndexOf("+");
    if (lastPlus === 0) return undefined;
    if (lastPlus > 0) {
      modPart = normalized.slice(0, lastPlus);
      keyPart = normalized.slice(lastPlus + 1);
    } else {
      keyPart = normalized;
    }
  }
  const mods: string[] = [];
  if (modPart.length > 0) {
    const seen = new Set<string>();
    for (const part of modPart.split("+")) {
      if (!Object.hasOwn(HUB_SHORTCUT_MODIFIERS, part) || seen.has(part)) return undefined;
      seen.add(part);
      mods.push(part);
    }
  }
  if (!HUB_SHORTCUT_KEY_RE.test(keyPart)) return undefined;
  const canonicalKey =
    keyPart === "pageup" ? "pageUp" : keyPart === "pagedown" ? "pageDown" : keyPart;
  return (mods.length > 0 ? `${mods.join("+")}+${canonicalKey}` : canonicalKey) as KeyId;
}

/**
 * Registers the configured hub shortcut if valid and non-empty.
 * Returns the canonical `KeyId` when registered, the trimmed raw string when invalid, or `""` when disabled/unavailable.
 */
export function registerCosmosHubShortcut(
  pi: CosmosShortcutApiLike,
  settings: Pick<CosmosSettings, "hubShortcut">,
  openHub: (ctx: CosmosExtensionContextLike) => Promise<void> | void,
): string {
  const shortcut = settings.hubShortcut.trim();
  if (shortcut.length === 0 || typeof pi.registerShortcut !== "function") return "";
  const keyId = parseHubShortcut(shortcut);
  if (!keyId) return shortcut;
  // Never call getShortcutConflict during extension load; OMP throws before runtime init.
  pi.registerShortcut(keyId, {
    description: "Open Augment Cosmos hub",
    handler: async (ctx) => {
      if (!isInteractiveTuiMainSession(ctx)) return;
      await openHub(ctx);
    },
  });
  return keyId;
}

function formatShortcutConflictMessage(shortcut: string, conflict: CosmosShortcutConflict): string {
  const holder =
    conflict.kind === "reserved"
      ? "OMP reserved keybinding"
      : conflict.kind === "keybinding"
        ? conflict.keybindings.join(", ") || "OMP keybinding"
        : conflict.extensionPath || "another extension";
  return `Cosmos hub shortcut "${shortcut}" conflicts with ${holder}. Update hubShortcut in /settings -> Plugins -> omp-augment and restart OMP for the change to take effect.`;
}

/** Checks the configured hub shortcut for syntax errors or host conflicts; safe to call only after runtime init. */
export function checkCosmosShortcutConflict(
  pi: CosmosShortcutApiLike,
  settings: Pick<CosmosSettings, "hubShortcut">,
): CosmosShortcutConflictCheck {
  const shortcut = settings.hubShortcut.trim();
  if (shortcut.length === 0) {
    return { shortcut, conflict: undefined, warning: undefined };
  }
  const keyId = parseHubShortcut(shortcut);
  if (!keyId) {
    const safeShortcut = cleanOneLine(shortcut, "invalid chord", 40);
    return {
      shortcut,
      conflict: undefined,
      warning: `Cosmos hub shortcut "${safeShortcut}" is not a valid key chord. Update hubShortcut in /settings -> Plugins -> omp-augment and restart OMP for the change to take effect.`,
    };
  }
  if (typeof pi.getShortcutConflict !== "function") {
    return { shortcut: keyId, conflict: undefined, warning: undefined };
  }
  const conflict = pi.getShortcutConflict(keyId);
  if (!conflict) {
    return { shortcut: keyId, conflict: undefined, warning: undefined };
  }
  return {
    shortcut: keyId,
    conflict,
    warning: formatShortcutConflictMessage(keyId, conflict),
  };
}
