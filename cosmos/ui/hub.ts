// UI domain module: hub menu, command parser, argument completions, message renderers, and command handler.

import { resolveAugmentCredentials } from "../../shared/auth.ts";
import {
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  type CosmosTransport,
} from "../client-core.ts";
import { getAgent, getMessages } from "../client/agents.ts";
import { cleanOneLine } from "../format.ts";
import {
  assertMainSession,
  checkCosmosToolCall,
  isInteractiveTuiMainSession,
  requestOneShotApproval,
  type CosmosExtensionContextLike,
} from "../guards.ts";
import { pollAgentUntilSettled } from "../poller.ts";
import { loadCosmosSettings, type CosmosSettings } from "../settings.ts";
import {
  resolveRuntimeHelpers,
  trySaveAttachment,
  validateRequiredId,
  type CosmosDefaultTransportFactory,
} from "../tools-shared.ts";
import {
  isRecord,
  type CosmosApprovalPrompt,
  type CosmosAttachmentEntry,
  type CosmosPollResult,
} from "../types.ts";
import {
  formatCosmosStatusLines,
  pickFromList,
  resolveUiSpaceId,
  type CosmosAutocompleteItemLike,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosMessageThemeLike,
  type CosmosUiRuntime,
} from "../ui-core.ts";
import { checkCosmosShortcutConflict, type CosmosLinkInspectors } from "../ux.ts";
import {
  browseEvents,
  browseIntegrations,
  browseSkills,
  browseTriggers,
  browseWebhooks,
  browseWorkflows,
  inspectCosmosEventSource,
  inspectCosmosSkill,
  inspectCosmosWebhook,
  inspectCosmosWorkflow,
  runSetWebhookSecretFlow,
} from "./automation.ts";
import {
  browseEnvironments,
  browseNetworks,
  browseTunnels,
  inspectCosmosEnvironment,
  inspectCosmosNetwork,
  runCreateNetworkInstallTokenFlow,
  type CosmosUiFlowDeps,
} from "./env-net.ts";
import {
  createExpertsResidentsFlows,
  formatExpertListItem,
  inspectCosmosExpert,
  loadAllExperts,
} from "./experts-residents.ts";
import {
  ATTACHED_HINT,
  createAttachedMessageDispatcher,
  createSessionFlows,
  getAttachedTurnLock,
  inspectCosmosSession,
  postCosmosPollOutcome,
  promptMessage,
  runArchiveSession,
  runDeleteSession,
  runOpenAsSubagent,
  runPinSession,
  runRenameSession,
  runStandaloneLaunch,
  runUploadFile,
  setFooter,
  setPollingFooter,
} from "./sessions.ts";
import {
  browseGroups,
  browseProjects,
  browseSpaces,
  inspectCosmosGroup,
  inspectCosmosProject,
} from "./org.ts";
import { createVfsKbFlows, inspectCosmosVfsFile } from "./vfs-kb.ts";

export const COSMOS_COMMAND_USAGE =
  "Usage: /cosmos [spaces | projects | groups | experts [query] | sessions [filter] | residents | skills [query] | triggers | events [source] | workflows | webhooks [set-secret <webhookId> [--from-file <path>]] | integrations | envs | tunnels [agentId] | networks [install-token <tunnelId>] | vfs [scope] | kb [action] | launch | attach <agentId> | subagent <agentId> | send <message> | model [modelId] | rename <newName> | tags [agentId] | mcp-request [agentId] [mcpConfigId] | refresh-git [agentId] | archive [agentId] | unarchive <agentId> | delete <agentId> | pin [agentId] | unpin [agentId] | upload <filePath> | detach | status]";

const NON_ASCII_RE = /[^\x00-\x7F]/;
const GRAPHEME_SEGMENTER = new Intl.Segmenter(undefined, { granularity: "grapheme" });
const COMMAND_COMPLETIONS = [
  { value: "spaces", label: "spaces", description: "Browse, create, rename, delete, or select active Cosmos Space filter" },
  { value: "projects", label: "projects", description: "Browse, create, manage agents, or delete Cosmos Projects" },
  { value: "groups", label: "groups", description: "Browse, create, edit, delete, or manage Cosmos Group members" },
  { value: "experts", label: "experts", description: "Browse or launch Cosmos Experts" },
  { value: "sessions", label: "sessions", description: "Browse, view, attach, or message cloud sessions" },
  { value: "residents", label: "residents", description: "Browse Cosmos Residents and sessions" },
  { value: "skills", label: "skills", description: "Browse, create, import, or update Cloud Skills" },
  { value: "triggers", label: "triggers", description: "Browse, create, edit, or delete Cloud Triggers" },
  { value: "events", label: "events", description: "Inspect recent Cloud Events" },
  { value: "workflows", label: "workflows", description: "Browse, create, edit, or delete Cloud Workflows" },
  { value: "webhooks", label: "webhooks", description: "Browse webhooks or set a webhook secret" },
  { value: "integrations", label: "integrations", description: "Browse integrations, list Slack channels, or invoke actions" },
  { value: "envs", label: "envs", description: "Browse cloud environments, base images, daemon pools, and operations" },
  { value: "tunnels", label: "tunnels", description: "Browse, open, or close cloud tunnels for a session" },
  { value: "networks", label: "networks", description: "Browse private networks, CAs, routes, and install tokens" },
  { value: "vfs", label: "vfs", description: "Browse, read, version, upload, comment, or delete VFS files" },
  { value: "kb", label: "kb", description: "Inspect KB manifest, preview snapshot, or sync locally" },
  { value: "launch", label: "launch", description: "Launch a standalone Cosmos session on default environment" },
  { value: "attach", label: "attach", description: "Attach this OMP branch to a cloud session ID" },
  { value: "subagent", label: "subagent", description: "Open a Cosmos session as a native OMP agent:// subagent" },
  { value: "send", label: "send", description: "Send a message to the attached Cosmos session" },
  { value: "model", label: "model", description: "Change the model for the attached Cosmos session" },
  { value: "rename", label: "rename", description: "Rename the attached Cosmos session" },
  { value: "tags", label: "tags", description: "Set or delete tags on a Cosmos session (defaults to attached)" },
  { value: "mcp-request", label: "mcp-request", description: "Request an MCP server for a Cosmos session" },
  { value: "refresh-git", label: "refresh-git", description: "Refresh github.com credentials for a session or daemon VM" },
  { value: "archive", label: "archive", description: "Archive a Cosmos session (defaults to attached)" },
  { value: "unarchive", label: "unarchive", description: "Unarchive a Cosmos session by ID" },
  { value: "delete", label: "delete", description: "Permanently delete a Cosmos session (one-shot approval)" },
  { value: "pin", label: "pin", description: "Pin a Cosmos session (defaults to attached)" },
  { value: "unpin", label: "unpin", description: "Unpin a Cosmos session (defaults to attached)" },
  { value: "upload", label: "upload", description: "Upload a local file (and send link if attached)" },
  { value: "detach", label: "detach", description: "Detach and cancel active Cosmos polling" },
  { value: "status", label: "status", description: "Show attachment, Space filter, auth readiness, and settings" },
] as const;

export type ParsedCosmosCommand =
  | { kind: "hub" }
  | { kind: "spaces" }
  | { kind: "projects" }
  | { kind: "groups" }
  | { kind: "experts"; query?: string }
  | { kind: "sessions"; filter?: string }
  | { kind: "residents" }
  | { kind: "skills"; query?: string }
  | { kind: "triggers" }
  | { kind: "events"; source?: string }
  | { kind: "workflows" }
  | { kind: "webhooks" }
  | { kind: "webhook_set_secret"; webhookId: string; fromFile?: string }
  | { kind: "integrations" }
  | { kind: "envs" }
  | { kind: "tunnels"; agentId?: string }
  | { kind: "networks" }
  | { kind: "network_install_token"; tunnelId: string }
  | { kind: "vfs"; args?: string }
  | { kind: "kb"; args?: string }
  | { kind: "launch" }
  | { kind: "attach"; agentId: string }
  | { kind: "subagent"; agentId: string }
  | { kind: "send"; message: string }
  | { kind: "model"; modelId?: string }
  | { kind: "rename"; newName: string }
  | { kind: "tags"; agentId?: string }
  | { kind: "mcp-request"; agentId?: string; mcpConfigId?: string }
  | { kind: "refresh-git"; agentId?: string }
  | { kind: "archive"; agentId?: string }
  | { kind: "unarchive"; agentId: string }
  | { kind: "delete"; agentId: string }
  | { kind: "pin"; agentId?: string }
  | { kind: "unpin"; agentId?: string }
  | { kind: "upload"; filePath: string }
  | { kind: "detach" }
  | { kind: "status" }
  | { kind: "invalid"; reason: string; usage: string };


function stripMatchingQuotes(value: string): string {
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === "\"" && last === "\"") || (first === "'" && last === "'")) {
      return value.slice(1, -1).trim();
    }
  }
  return value;
}

export function getCosmosCommandCompletions(argumentPrefix: string): CosmosAutocompleteItemLike[] | null {
  const trimmed = argumentPrefix.trimStart();
  if (trimmed.includes(" ")) return null;
  const lowered = trimmed.toLowerCase();
  const matches = COMMAND_COMPLETIONS.filter((item) => item.value.startsWith(lowered));
  return matches.length > 0 ? matches.map((item) => ({ ...item })) : null;
}

export function parseCosmosCommandArgs(rawArgs: string): ParsedCosmosCommand {
  const trimmed = rawArgs.trim();
  if (trimmed.length === 0) return { kind: "hub" };
  const firstSpace = trimmed.search(/\s/);
  const subcommand = (firstSpace === -1 ? trimmed : trimmed.slice(0, firstSpace)).toLowerCase();
  const rest = firstSpace === -1 ? "" : trimmed.slice(firstSpace).trim();

  if (subcommand === "spaces") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "spaces does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "spaces" };
  }
  if (subcommand === "projects") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "projects does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "projects" };
  }
  if (subcommand === "groups") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "groups does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "groups" };
  }
  if (subcommand === "experts") {
    return rest.length > 0 ? { kind: "experts", query: rest } : { kind: "experts" };
  }
  if (subcommand === "sessions") {
    return rest.length > 0 ? { kind: "sessions", filter: rest } : { kind: "sessions" };
  }
  if (subcommand === "residents") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "residents does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "residents" };
  }
  if (subcommand === "skills") {
    return rest.length > 0 ? { kind: "skills", query: rest } : { kind: "skills" };
  }
  if (subcommand === "triggers") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "triggers does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "triggers" };
  }
  if (subcommand === "events") {
    return rest.length > 0 ? { kind: "events", source: rest } : { kind: "events" };
  }
  if (subcommand === "workflows") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "workflows does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "workflows" };
  }
  if (subcommand === "webhooks") {
    if (rest.length === 0) return { kind: "webhooks" };
    const actionMatch = /^(\S+)(?:\s+(.*))?$/.exec(rest);
    const action = (actionMatch?.[1] ?? "").toLowerCase();
    const actionRest = (actionMatch?.[2] ?? "").trim();
    if (action !== "set-secret") {
      return {
        kind: "invalid",
        reason: "Unknown webhooks subcommand. Expected: webhooks set-secret <webhookId> [--from-file <path>].",
        usage: COSMOS_COMMAND_USAGE,
      };
    }
    const idMatch = /^(\S+)(?:\s+(.*))?$/.exec(actionRest);
    const webhookId = idMatch?.[1] ?? "";
    if (webhookId.length === 0 || webhookId.startsWith("-")) {
      return {
        kind: "invalid",
        reason: "webhooks set-secret requires a <webhookId>.",
        usage: COSMOS_COMMAND_USAGE,
      };
    }
    const afterId = (idMatch?.[2] ?? "").trim();
    if (afterId.length === 0) {
      return { kind: "webhook_set_secret", webhookId };
    }
    const flagMatch = /^--from-file(?:\s+(.*))?$/.exec(afterId);
    if (!flagMatch) {
      return {
        kind: "invalid",
        reason: "Invalid arguments for webhooks set-secret. Expected: webhooks set-secret <webhookId> [--from-file <path>].",
        usage: COSMOS_COMMAND_USAGE,
      };
    }
    const rawFromFile = (flagMatch[1] ?? "").trim();
    let fromFile = "";
    const quote = rawFromFile[0];
    if (quote === "\"" || quote === "'") {
      const closeIdx = rawFromFile.indexOf(quote, 1);
      if (closeIdx === -1) {
        return {
          kind: "invalid",
          reason: "webhooks set-secret --from-file has an unclosed quote.",
          usage: COSMOS_COMMAND_USAGE,
        };
      }
      if (rawFromFile.slice(closeIdx + 1).trim().length > 0) {
        return {
          kind: "invalid",
          reason: "webhooks set-secret accepts only --from-file <path>.",
          usage: COSMOS_COMMAND_USAGE,
        };
      }
      fromFile = rawFromFile.slice(1, closeIdx).trim();
    } else if (/(?:^|\s)-(?=\S)/.test(rawFromFile)) {
      return {
        kind: "invalid",
        reason: "webhooks set-secret --from-file requires a <path> (and accepts no extra flags).",
        usage: COSMOS_COMMAND_USAGE,
      };
    } else {
      fromFile = rawFromFile;
    }
    if (fromFile.length === 0) {
      return {
        kind: "invalid",
        reason: "webhooks set-secret --from-file requires a <path>.",
        usage: COSMOS_COMMAND_USAGE,
      };
    }
    return { kind: "webhook_set_secret", webhookId, fromFile };
  }
  if (subcommand === "integrations") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "integrations does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "integrations" };
  }
  if (subcommand === "envs") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "envs does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "envs" };
  }
  if (subcommand === "tunnels") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "tunnels accepts at most one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "tunnels", agentId: rest } : { kind: "tunnels" };
  }
  if (subcommand === "networks") {
    if (rest.length === 0) return { kind: "networks" };
    const actionMatch = /^(\S+)(?:\s+(.*))?$/.exec(rest);
    const action = (actionMatch?.[1] ?? "").toLowerCase();
    const actionRest = (actionMatch?.[2] ?? "").trim();
    if (action !== "install-token") {
      return {
        kind: "invalid",
        reason: "Unknown networks subcommand. Expected: networks install-token <tunnelId>.",
        usage: COSMOS_COMMAND_USAGE,
      };
    }
    if (actionRest.length === 0 || /\s/.test(actionRest)) {
      return {
        kind: "invalid",
        reason: "networks install-token requires exactly one <tunnelId>.",
        usage: COSMOS_COMMAND_USAGE,
      };
    }
    return { kind: "network_install_token", tunnelId: actionRest };
  }
  if (subcommand === "vfs") {
    return rest.length > 0 ? { kind: "vfs", args: rest } : { kind: "vfs" };
  }
  if (subcommand === "kb") {
    return rest.length > 0 ? { kind: "kb", args: rest } : { kind: "kb" };
  }
  if (subcommand === "launch") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "launch does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "launch" };
  }
  if (subcommand === "attach") {
    if (rest.length === 0 || /\s/.test(rest)) {
      return { kind: "invalid", reason: "attach requires exactly one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "attach", agentId: rest };
  }
  if (subcommand === "subagent") {
    if (rest.length === 0 || /\s/.test(rest)) {
      return { kind: "invalid", reason: "subagent requires exactly one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "subagent", agentId: rest };
  }
  if (subcommand === "send") {
    if (rest.length === 0) {
      return { kind: "invalid", reason: "send requires a <message>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "send", message: rest };
  }
  if (subcommand === "model") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "model accepts at most one <modelId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "model", modelId: rest } : { kind: "model" };
  }
  if (subcommand === "rename") {
    if (rest.length === 0) {
      return { kind: "invalid", reason: "rename requires a <newName>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "rename", newName: rest };
  }
  if (subcommand === "tags") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "tags accepts at most one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "tags", agentId: rest } : { kind: "tags" };
  }
  if (subcommand === "mcp-request") {
    const tokens = rest.length > 0 ? rest.split(/\s+/).filter((t) => t.length > 0) : [];
    if (tokens.length > 2) {
      return { kind: "invalid", reason: "mcp-request accepts at most <agentId> and <mcpConfigId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return {
      kind: "mcp-request",
      ...(tokens[0] ? { agentId: tokens[0] } : {}),
      ...(tokens[1] ? { mcpConfigId: tokens[1] } : {}),
    };
  }
  if (subcommand === "refresh-git") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "refresh-git accepts at most one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "refresh-git", agentId: rest } : { kind: "refresh-git" };
  }
  if (subcommand === "archive") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "archive accepts at most one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "archive", agentId: rest } : { kind: "archive" };
  }
  if (subcommand === "unarchive") {
    if (rest.length === 0 || /\s/.test(rest)) {
      return { kind: "invalid", reason: "unarchive requires exactly one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "unarchive", agentId: rest };
  }
  if (subcommand === "delete") {
    if (rest.length === 0 || /\s/.test(rest)) {
      return { kind: "invalid", reason: "delete requires exactly one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "delete", agentId: rest };
  }
  if (subcommand === "pin") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "pin accepts at most one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "pin", agentId: rest } : { kind: "pin" };
  }
  if (subcommand === "unpin") {
    if (/\s/.test(rest)) {
      return { kind: "invalid", reason: "unpin accepts at most one <agentId>.", usage: COSMOS_COMMAND_USAGE };
    }
    return rest.length > 0 ? { kind: "unpin", agentId: rest } : { kind: "unpin" };
  }
  if (subcommand === "upload") {
    const filePath = stripMatchingQuotes(rest);
    if (filePath.length === 0) {
      return { kind: "invalid", reason: "upload requires a <filePath>.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "upload", filePath };
  }
  if (subcommand === "detach") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "detach does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "detach" };
  }
  if (subcommand === "status") {
    if (rest.length > 0) {
      return { kind: "invalid", reason: "status does not accept extra arguments.", usage: COSMOS_COMMAND_USAGE };
    }
    return { kind: "status" };
  }
  return {
    kind: "invalid",
    reason: `Unknown subcommand: ${cleanOneLine(subcommand, "unknown", 40)}.`,
    usage: COSMOS_COMMAND_USAGE,
  };
}


// Splits on newlines, expands tabs, and wraps by grapheme width (non-ASCII counted as 2 cells).
function wrapTextLine(line: string, width: number): string[] {
  const maxWidth = Math.max(1, Math.floor(width));
  const expanded = line.replace(/\r\n|\r|\n/g, "\n").replace(/\t/g, "  ");
  const out: string[] = [];
  for (const rawPart of expanded.split("\n")) {
    if (rawPart.length === 0) {
      out.push("");
      continue;
    }
    let current = "";
    let currentWidth = 0;
    for (const { segment } of GRAPHEME_SEGMENTER.segment(rawPart)) {
      const cellWidth = NON_ASCII_RE.test(segment) ? 2 : 1;
      if (currentWidth > 0 && currentWidth + cellWidth > maxWidth) {
        out.push(current);
        current = segment;
        currentWidth = cellWidth;
        continue;
      }
      current += segment;
      currentWidth += cellWidth;
    }
    out.push(current);
  }
  return out;
}

function measureDisplayWidth(text: string): number {
  let total = 0;
  for (const { segment } of GRAPHEME_SEGMENTER.segment(text)) {
    total += NON_ASCII_RE.test(segment) ? 2 : 1;
  }
  return total;
}

function styleFg(
  theme: CosmosMessageThemeLike | undefined,
  color: "accent" | "muted" | "userMessageText",
  text: string,
): string {
  return typeof theme?.fg === "function" ? theme.fg(color, text) : text;
}

function renderCosmosUserRows(
  text: string,
  width: number,
  theme: CosmosMessageThemeLike | undefined,
): string[] {
  const safeWidth = Math.max(1, Math.floor(width));
  const cleaned = sanitizeForDisplay(text);
  const hasMargins = safeWidth >= 4;
  const innerWidth = hasMargins ? Math.max(1, safeWidth - 4) : safeWidth;
  const leftPad = hasMargins ? "  " : "";
  const bg = (content: string) =>
    typeof theme?.bg === "function" ? theme.bg("userMessageBg", content) : content;
  const blank = bg(" ".repeat(safeWidth));
  const rows = wrapTextLine(cleaned, innerWidth).map((line) => {
    const lineWidth = measureDisplayWidth(line);
    const rightMargin = Math.max(0, safeWidth - (hasMargins ? 2 : 0) - lineWidth);
    return bg(`${leftPad}${styleFg(theme, "userMessageText", line)}${" ".repeat(rightMargin)}`);
  });
  return [blank, ...rows, blank];
}

function renderCosmosReplyRows(
  text: string,
  status: string | undefined,
  width: number,
  theme: CosmosMessageThemeLike | undefined,
): string[] {
  const safeWidth = Math.max(1, Math.floor(width));
  const out: string[] = [];
  for (const rawLine of sanitizeForDisplay(text).split("\n")) {
    const trimmed = rawLine.trimStart();
    const muted = trimmed.startsWith("[tool:")
      || trimmed.startsWith("[tool_result")
      || trimmed.startsWith("[thinking")
      || trimmed.startsWith("[event:");
    for (const wrapped of wrapTextLine(rawLine, safeWidth)) {
      out.push(muted ? styleFg(theme, "muted", wrapped) : wrapped);
    }
  }
  const cleanStatus = status ? cleanOneLine(status, "", 24) : "";
  if (cleanStatus.length > 0 && cleanStatus !== "IDLE" && cleanStatus !== "COMPLETED") {
    out.push(styleFg(theme, "muted", `[${cleanStatus}]`));
  }
  out.push("");
  return out;
}

// Registers native OMP renderers for cosmos-user, cosmos-reply, cosmos-notice, and cosmos-transcript messages.
export function registerCosmosMessageRenderers(pi: CosmosCommandApiLike): void {
  if (typeof pi.registerMessageRenderer !== "function") return;

  pi.registerMessageRenderer("cosmos-user", (message, _options, theme) => ({
    render: (width: number) =>
      renderCosmosUserRows(typeof message.content === "string" ? message.content : "", width, theme),
  }));

  pi.registerMessageRenderer("cosmos-reply", (message, _options, theme) => ({
    render: (width: number) => {
      const details = isRecord(message.details) ? message.details : undefined;
      const status = typeof details?.status === "string" ? details.status : undefined;
      return renderCosmosReplyRows(
        typeof message.content === "string" ? message.content : "",
        status,
        width,
        theme,
      );
    },
  }));

  pi.registerMessageRenderer("cosmos-notice", (message, _options, theme) => ({
    render: (width: number) => {
      const safeWidth = Math.max(1, Math.floor(width));
      const raw = typeof message.content === "string" ? message.content : "";
      return wrapTextLine(sanitizeForDisplay(raw), safeWidth).map((line) =>
        styleFg(theme, "muted", line),
      );
    },
    isTranscriptBlockCompact: () => true,
  }));

  pi.registerMessageRenderer("cosmos-transcript", (message, _options, theme) => ({
    render: (width: number) => {
      const safeWidth = Math.max(1, Math.floor(width));
      const details = isRecord(message.details) ? message.details : undefined;
      const header = typeof details?.header === "string"
        ? details.header
        : (typeof message.content === "string" ? message.content : "");
      const rawItems = Array.isArray(details?.messages) ? details.messages : [];
      const out: string[] = [];
      if (header.length > 0) {
        for (const line of wrapTextLine(sanitizeForDisplay(header), safeWidth)) {
          out.push(styleFg(theme, "muted", line));
        }
      }
      const items: Array<{ role: "user" | "assistant"; text: string }> = [];
      for (const rawItem of rawItems) {
        if (!isRecord(rawItem)) continue;
        if ((rawItem.role === "user" || rawItem.role === "assistant") && typeof rawItem.text === "string") {
          items.push({ role: rawItem.role, text: rawItem.text });
        }
      }
      if (items.length > 0 && header.length > 0) {
        out.push("");
      }
      for (const item of items) {
        if (item.role === "user") {
          out.push(...renderCosmosUserRows(item.text, safeWidth, theme), "");
          continue;
        }
        out.push(...renderCosmosReplyRows(item.text, undefined, safeWidth, theme));
      }
      return out;
    },
  }));
}



// Strictly read-only link inspectors for cosmos:session/<id>, expert/<id>, skill/<id>, trigger/<id>, workflow/<id>, webhook/<id>, project/<id>, group/<id>, network/<id>, env/<id>, and vfs/<scope>/<spaceId-or-->/<encoded-path>.
export function createCosmosLinkInspectorsCore(
  runtime: CosmosUiRuntime,
  defaultTransportFactory: CosmosDefaultTransportFactory,
): CosmosLinkInspectors {
  const { loadSettings, getTransport } = resolveRuntimeHelpers(
    {
      sessionId: runtime.sessionId,
      loadSettings: runtime.loadSettings,
      transportFactory: runtime.transportFactory,
    },
    defaultTransportFactory,
  );
  const deps: CosmosLinkInspectorDeps = { loadSettings, getTransport };
  return {
    inspectSession: (id, ctx) => inspectCosmosSession(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectExpert: (id, ctx) => inspectCosmosExpert(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectSkill: (skillId, ctx) => inspectCosmosSkill(skillId, ctx, deps, runtime.getLifecycleSignal()),
    inspectEventSource: (eventSourceId, ctx) =>
      inspectCosmosEventSource(eventSourceId, ctx, deps, runtime.getLifecycleSignal()),
    inspectWorkflow: (workflowId, ctx) =>
      inspectCosmosWorkflow(workflowId, ctx, deps, runtime.getLifecycleSignal()),
    inspectWebhook: (webhookId, ctx) =>
      inspectCosmosWebhook(webhookId, ctx, deps, runtime.getLifecycleSignal()),
    inspectProject: (projectId, ctx) =>
      inspectCosmosProject(projectId, ctx, deps, runtime.getLifecycleSignal()),
    inspectGroup: (groupId, ctx) =>
      inspectCosmosGroup(groupId, ctx, deps, runtime.getLifecycleSignal()),
    inspectNetwork: (networkId, ctx) =>
      inspectCosmosNetwork(networkId, ctx, deps, runtime.getLifecycleSignal()),
    inspectEnvironment: (envId, ctx) =>
      inspectCosmosEnvironment(envId, ctx, deps, runtime.getLifecycleSignal()),
    inspectVfsFile: (target, ctx) =>
      inspectCosmosVfsFile(target, ctx, deps, runtime.getLifecycleSignal()),
  };
}

export function createCosmosCommandHandlerCore(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
  defaultTransportFactory: CosmosDefaultTransportFactory,
): (rawArgs: string, ctx: CosmosCommandContextLike) => Promise<void> {
  const { loadSettings, getTransport } = resolveRuntimeHelpers(
    {
      sessionId: runtime.sessionId,
      loadSettings: runtime.loadSettings,
      transportFactory: runtime.transportFactory,
    },
    defaultTransportFactory,
  );
  const dispatchAttachedMessage = createAttachedMessageDispatcher(pi, runtime, defaultTransportFactory);

  const approveMutation = async (
    ctx: CosmosCommandContextLike,
    toolName: string,
    prompt: CosmosApprovalPrompt,
    signal: AbortSignal,
  ): Promise<CosmosSettings | undefined> => {
    const currentSettings = loadSettings(ctx);
    const initialBlock = checkCosmosToolCall(toolName, ctx, currentSettings);
    if (initialBlock) {
      ctx.ui?.notify?.(initialBlock.reason, "warning");
      return undefined;
    }
    const approval = await requestOneShotApproval(ctx, prompt, signal);
    if (!approval.approved) {
      ctx.ui?.notify?.(approval.reason, "info");
      return undefined;
    }
    const freshSettings = loadSettings(ctx);
    const recheckBlock = checkCosmosToolCall(toolName, ctx, freshSettings);
    if (recheckBlock) {
      ctx.ui?.notify?.(recheckBlock.reason, "warning");
      return undefined;
    }
    if (signal.aborted) return undefined;
    return freshSettings;
  };

  const checkAuthReady = async (ctx: CosmosExtensionContextLike): Promise<boolean> => {
    if (runtime.checkAuth) {
      return runtime.checkAuth(ctx);
    }
    try {
      await resolveAugmentCredentials(ctx.modelRegistry);
      return true;
    } catch {
      return false;
    }
  };

  const runPoll = async (opts: {
    ctx: CosmosCommandContextLike;
    transport: CosmosTransport;
    agentId: string;
    pollLabel: string;
    footerAdvisor?: string;
    previousMessageIds: ReadonlySet<string>;
    settings: CosmosSettings;
    signal: AbortSignal;
    syncAttachmentBase?: CosmosAttachmentEntry;
    refreshMetadataOnSettle?: boolean;
    model?: string;
  }): Promise<void> => {
    const startedAt = Date.now();
    const footerLabel = opts.footerAdvisor || opts.pollLabel;
    setPollingFooter(opts.ctx, opts.settings, footerLabel, "STARTING", 0, opts.model);

    let pollResult: CosmosPollResult;
    try {
      pollResult = await pollAgentUntilSettled({
        transport: opts.transport,
        agentId: opts.agentId,
        previousMessageIds: opts.previousMessageIds,
        pollIntervalMs: opts.settings.pollIntervalSeconds * 1000,
        timeoutMs: opts.settings.pollTimeoutSeconds * 1000,
        signal: opts.signal,
        messageLimit: opts.settings.defaultListLimit,
        onProgress: (event) => {
          if (opts.signal.aborted) return;
          const elapsedSeconds = (Date.now() - startedAt) / 1000;
          setPollingFooter(opts.ctx, opts.settings, footerLabel, event.status, elapsedSeconds, opts.model);
        },
      });
    } finally {
      if (!opts.signal.aborted) {
        setFooter(opts.ctx, opts.settings, runtime.getAttachment());
      }
    }

    if (opts.signal.aborted || pollResult.aborted) {
      opts.ctx.ui?.notify?.(`Polling cancelled for Cosmos session ${cleanOneLine(opts.agentId)}.`, "info");
      return;
    }
    if (opts.syncAttachmentBase) {
      let refreshedName: string | undefined;
      let refreshedModel: string | undefined;
      if (opts.refreshMetadataOnSettle || !opts.syncAttachmentBase.agentName || !opts.syncAttachmentBase.model) {
        try {
          const latestAgent = await getAgent(opts.transport, opts.agentId, opts.signal);
          if (!opts.signal.aborted) {
            refreshedName = latestAgent.agentName || undefined;
            refreshedModel = latestAgent.model || undefined;
          }
        } catch {
          // Best-effort metadata sync; never drop the settled reply.
        }
      }
      if (opts.signal.aborted) return;
      const lastMessageId = pollResult.messages.at(-1)?.id;
      const syncedEntry: CosmosAttachmentEntry = {
        version: 1,
        action: "sync",
        agentId: opts.agentId,
        ...(refreshedName ? { agentName: refreshedName } : {}),
        ...(refreshedModel ? { model: refreshedModel } : {}),
        lastStatus: pollResult.status,
        ...(lastMessageId ? { lastMessageId } : {}),
        updatedAt: new Date().toISOString(),
      };
      const syncRes = trySaveAttachment(pi, syncedEntry, runtime.onAttachment);
      if (syncRes.error) {
        opts.ctx.ui?.notify?.(`Warning: failed to persist session sync: ${syncRes.error}`, "warning");
      }
      setFooter(opts.ctx, opts.settings, runtime.getAttachment());
    }
    postCosmosPollOutcome(pi, opts.ctx, opts.agentId, opts.pollLabel, pollResult, opts.settings);
  };

  const turnLock = getAttachedTurnLock(runtime);

  const acquireAttachedTurnLock = (signal: AbortSignal): boolean => {
    if (signal.aborted) return false;
    if (turnLock.inFlight && !turnLock.signal?.aborted) return false;
    turnLock.inFlight = true;
    turnLock.signal = signal;
    return true;
  };

  const releaseAttachedTurnLock = (signal: AbortSignal): void => {
    if (turnLock.signal === signal) {
      turnLock.inFlight = false;
      turnLock.signal = undefined;
    }
  };

  const startBackgroundPoll: NonNullable<CosmosUiFlowDeps["startBackgroundPoll"]> = (opts) => {
    if (opts.signal.aborted) return;
    // Poll in the background with the shared attached-turn lock so the prompt stays responsive and /cosmos detach cancels it.
    turnLock.inFlight = true;
    turnLock.signal = opts.signal;
    const onAbort = (): void => {
      if (turnLock.signal === opts.signal) {
        turnLock.inFlight = false;
        turnLock.signal = undefined;
      }
    };
    opts.signal.addEventListener("abort", onAbort, { once: true });
    setPollingFooter(opts.ctx, opts.settings, opts.footerAdvisor || opts.pollLabel, "STARTING", 0, opts.model);

    void (async () => {
      try {
        await runPoll({
          ctx: opts.ctx,
          transport: opts.transport,
          agentId: opts.agentId,
          pollLabel: opts.pollLabel,
          footerAdvisor: opts.footerAdvisor,
          previousMessageIds: opts.previousMessageIds ?? new Set<string>(),
          settings: opts.settings,
          signal: opts.signal,
          syncAttachmentBase: opts.syncAttachmentBase,
          refreshMetadataOnSettle: opts.refreshMetadataOnSettle,
          model: opts.model,
        });
      } catch (err) {
        if (opts.signal.aborted) {
          opts.ctx.ui?.notify?.(`Polling cancelled for Cosmos session ${cleanOneLine(opts.agentId)}.`, "info");
          return;
        }
        opts.ctx.ui?.notify?.(`Cosmos error: ${sanitizeCosmosErrorMessage(err)}`, "error");
      } finally {
        opts.signal.removeEventListener("abort", onAbort);
        if (turnLock.signal === opts.signal) {
          turnLock.inFlight = false;
          turnLock.signal = undefined;
        }
      }
    })();
  };


  const showStatus = async (ctx: CosmosCommandContextLike): Promise<void> => {
    const { settings, sources } = runtime.loadSettings
      ? runtime.loadSettings(ctx)
      : loadCosmosSettings({ cwd: ctx?.cwd });
    const authenticated = await checkAuthReady(ctx);
    let activeSpaceId: string | undefined;
    try {
      const override = runtime.getSelectedSpaceId?.();
      const resolved = resolveUiSpaceId(settings, runtime);
      if (resolved) {
        activeSpaceId = override !== undefined ? `${cleanOneLine(resolved)} (override)` : resolved;
      }
      if (!resolved && override !== undefined) {
        activeSpaceId = "all spaces (override)";
      }
    } catch (err) {
      activeSpaceId = `invalid (${sanitizeCosmosErrorMessage(err)})`;
    }
    const shortcutCheck = checkCosmosShortcutConflict(
      pi,
      runtime.registeredShortcut !== undefined
        ? { ...settings, hubShortcut: runtime.registeredShortcut }
        : settings,
    );
    const shortcutStatus = shortcutCheck.shortcut.length === 0
      ? "(disabled)"
      : shortcutCheck.conflict
        ? `${cleanOneLine(shortcutCheck.shortcut, "", 40)} (conflict: ${cleanOneLine(shortcutCheck.warning ?? shortcutCheck.conflict.kind, "conflict", 240)})`
        : shortcutCheck.warning
          ? `${cleanOneLine(shortcutCheck.shortcut, "", 40)} (invalid: ${cleanOneLine(shortcutCheck.warning, "invalid chord", 240)})`
          : `${cleanOneLine(shortcutCheck.shortcut, "", 40)} (OK)`;
    const activeSubagents = runtime.subagentTracker
      ? runtime.subagentTracker.list().map((entry) => `agent://${cleanOneLine(entry.info.id)}`)
      : [];
    const lines = formatCosmosStatusLines({
      attachment: runtime.getAttachment(),
      activeSpaceId,
      authenticated,
      settings,
      sources,
      shortcutStatus,
      activeSubagents,
    });
    ctx.ui?.notify?.(lines.join("\n"), "info");
  };


  const {
    flowDeps,
    runSendFollowUp,
    attachSession,
    runChangeModel,
    refreshAttachedSession,
    detachSession,
    viewTranscript,
    showSessionActions,
    browseSessions,
    promptSessionFilters,
    runSessionTagsCommand,
    runRequestMcpCommand,
    runRefreshGitCommand,
  } = createSessionFlows({
    pi,
    runtime,
    loadSettings,
    getTransport,
    approveMutation,
    runPoll,
    startBackgroundPoll,
    acquireAttachedTurnLock,
    releaseAttachedTurnLock,
    loadAllExperts,
    formatExpertListItem,
  });

  const {
    browseVfs,
    browseKb,
  } = createVfsKbFlows(flowDeps);

  const {
    browseExperts,
    browseResidents,
  } = createExpertsResidentsFlows({
    pi,
    runtime,
    loadSettings,
    getTransport,
    approveMutation,
    startBackgroundPoll,
    flowDeps,
    attachedHint: ATTACHED_HINT,
    promptMessage,
    attachSession,
    showSessionActions,
  });

  const openHub = async (ctx: CosmosCommandContextLike, opSignal: AbortSignal): Promise<void> => {
    const attached = runtime.getAttachment();
    const canSend = isInteractiveTuiMainSession(ctx);
    const items: Array<CosmosListItem<"spaces" | "projects" | "groups" | "experts" | "launch" | "sessions" | "filter_sessions" | "residents" | "skills" | "triggers" | "events" | "workflows" | "webhooks" | "integrations" | "envs" | "tunnels" | "networks" | "vfs" | "kb" | "view_attached" | "refresh_attached" | "send_attached" | "model_attached" | "tags_attached" | "mcp_attached" | "refresh_git_attached" | "detach" | "status">> = [
      { label: "Browse Cloud Sessions", description: "[Sessions & Files] View transcript, attach, or send message", value: "sessions" },
      ...(canSend ? [
        { label: "Launch standalone session", description: "[Sessions & Files] Start a cloud session on the default Cosmos environment", value: "launch" as const },
      ] : []),
      { label: "Filter Cloud Sessions", description: "[Sessions & Files] Include archived sessions or filter by Expert", value: "filter_sessions" },
      { label: "Files / VFS", description: "[Sessions & Files] Browse, read, version, upload, comment, or delete VFS files", value: "vfs" },
      { label: "Knowledge Base", description: "[Sessions & Files] Inspect KB manifest, preview snapshot, or sync locally", value: "kb" },
      { label: "Browse Experts", description: "[Experts & Residents] Inspect posture or launch a cloud Expert", value: "experts" },
      { label: "Browse Residents", description: "[Experts & Residents] Inspect Residents and sessions", value: "residents" },
      { label: "Cloud Skills", description: "[Automation] Browse, create, import, or propose versions for skills", value: "skills" },
      { label: "Cloud Triggers", description: "[Automation] Manage event sources (webhooks, schedules, integrations)", value: "triggers" },
      { label: "Cloud Events", description: "[Automation] Inspect recent redacted cloud events", value: "events" },
      { label: "Cloud Workflows", description: "[Automation] Browse, create, edit, or delete Cloud Workflows", value: "workflows" },
      { label: "Cloud Webhooks", description: "[Automation] Browse webhooks, setup instructions, or set secrets", value: "webhooks" },
      { label: "Cloud Integrations", description: "[Automation] Browse integrations, list Slack channels, or invoke actions", value: "integrations" },
      { label: "Cloud Environments", description: "[Infrastructure & Org] Browse base images, daemon pools, and async operations", value: "envs" },
      { label: "Cloud Tunnels", description: "[Infrastructure & Org] Browse, open, or close cloud tunnels", value: "tunnels" },
      { label: "Private Networks", description: "[Infrastructure & Org] Browse networks, CAs, routes, and install tokens", value: "networks" },
      { label: "Spaces", description: "[Infrastructure & Org] Browse, create, rename, delete, or select active Space filter", value: "spaces" },
      { label: "Projects", description: "[Infrastructure & Org] Browse, create, manage agents, or delete Cosmos Projects", value: "projects" },
      { label: "Groups", description: "[Infrastructure & Org] Browse, create, edit, delete, or manage Cosmos Group members", value: "groups" },
      ...(attached?.agentId ? [
        { label: "Attached: View transcript", description: cleanOneLine(attached.agentName || attached.agentId, attached.agentId, 50), value: "view_attached" as const },
        { label: "Attached: Refresh", description: "Fetch latest status from Cosmos", value: "refresh_attached" as const },
        ...(canSend ? [
          { label: "Attached: Send message", value: "send_attached" as const },
          { label: "Attached: Change model", description: "Switch the model used by this Cosmos session", value: "model_attached" as const },
          { label: "Attached: Manage tags", description: "Set or delete tags on the attached session", value: "tags_attached" as const },
          { label: "Attached: Request MCP server", description: "Request an MCP server for the attached session", value: "mcp_attached" as const },
          { label: "Attached: Refresh git credentials", description: "Refresh github.com credentials for a session or daemon VM", value: "refresh_git_attached" as const },
        ] : []),
        { label: "Attached: Detach", value: "detach" as const },
      ] : []),
      { label: "Status", description: "Show attachment, Space filter, auth readiness, and settings", value: "status" },
    ];
    const choice = await pickFromList(ctx, "Augment Cosmos", items, {
      noun: "actions",
      signal: opSignal,
      filterThreshold: Number.POSITIVE_INFINITY,
    });
    if (!choice || opSignal.aborted) return;
    if (choice === "spaces") {
      await browseSpaces(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "projects") {
      await browseProjects(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "groups") {
      await browseGroups(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "experts") {
      await browseExperts(ctx, undefined, opSignal);
      return;
    }
    if (choice === "launch") {
      await runStandaloneLaunch(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "sessions") {
      await browseSessions(ctx, undefined, opSignal);
      return;
    }
    if (choice === "filter_sessions") {
      await promptSessionFilters(ctx, opSignal);
      return;
    }
    if (choice === "residents") {
      await browseResidents(ctx, opSignal);
      return;
    }
    if (choice === "skills") {
      await browseSkills(ctx, flowDeps, undefined, opSignal);
      return;
    }
    if (choice === "triggers") {
      await browseTriggers(ctx, flowDeps, opSignal);
      return;
    }
    if (choice === "events") {
      await browseEvents(ctx, flowDeps, undefined, opSignal);
      return;
    }
    if (choice === "workflows") {
      await browseWorkflows(ctx, flowDeps, undefined, opSignal);
      return;
    }
    if (choice === "webhooks") {
      await browseWebhooks(ctx, flowDeps, opSignal);
      return;
    }
    if (choice === "integrations") {
      await browseIntegrations(ctx, flowDeps, opSignal);
      return;
    }
    if (choice === "envs") {
      await browseEnvironments(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "tunnels") {
      await browseTunnels(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "networks") {
      await browseNetworks(flowDeps, ctx, opSignal);
      return;
    }
    if (choice === "vfs") {
      await browseVfs(ctx, opSignal);
      return;
    }
    if (choice === "kb") {
      await browseKb(ctx, opSignal);
      return;
    }
    if (choice === "view_attached" && attached?.agentId) {
      await viewTranscript(ctx, attached.agentId, opSignal);
      return;
    }
    if (choice === "refresh_attached" && attached?.agentId) {
      await refreshAttachedSession(ctx, attached, opSignal);
      return;
    }
    if (choice === "send_attached" && attached?.agentId) {
      await runSendFollowUp(ctx, attached.agentId, opSignal, attached.agentName || attached.agentId);
      return;
    }
    if (choice === "model_attached" && attached?.agentId) {
      await runChangeModel(ctx, attached.agentId, undefined, opSignal, attached.agentName || attached.agentId);
      return;
    }
    if (choice === "tags_attached" && attached?.agentId) {
      await runSessionTagsCommand(attached.agentId, ctx, opSignal);
      return;
    }
    if (choice === "mcp_attached" && attached?.agentId) {
      await runRequestMcpCommand(attached.agentId, ctx, opSignal);
      return;
    }
    if (choice === "refresh_git_attached" && attached?.agentId) {
      await runRefreshGitCommand(attached.agentId, ctx, opSignal);
      return;
    }
    if (choice === "detach") {
      detachSession(ctx);
      return;
    }
    await showStatus(ctx);
  };

  return async (rawArgs: string, ctx: CosmosCommandContextLike): Promise<void> => {
    const parsed = parseCosmosCommandArgs(rawArgs);
    if (parsed.kind === "invalid") {
      ctx.ui?.notify?.(`${parsed.reason}\n${parsed.usage}`, "warning");
      return;
    }
    const mainGate = assertMainSession(ctx, "/cosmos");
    if (!mainGate.ok) {
      ctx.ui?.notify?.(mainGate.reason, "warning");
      return;
    }
    if (parsed.kind === "detach") {
      detachSession(ctx);
      return;
    }
    if (parsed.kind === "status") {
      await showStatus(ctx);
      return;
    }
    if (parsed.kind === "send") {
      const attached = runtime.getAttachment();
      if (!attached?.agentId) {
        ctx.ui?.notify?.("No attached Cosmos session. Attach one via /cosmos sessions or launch an Expert first.", "warning");
        return;
      }
      if (!isInteractiveTuiMainSession(ctx)) {
        ctx.ui?.notify?.("Sending messages via /cosmos send requires an interactive TUI main session.", "warning");
        return;
      }
      await dispatchAttachedMessage(attached, parsed.message, ctx);
      return;
    }

    const opSignal = runtime.getLifecycleSignal();
    try {
      if (parsed.kind === "model") {
        const attached = runtime.getAttachment();
        if (!attached?.agentId) {
          ctx.ui?.notify?.("No attached Cosmos session. Attach one via /cosmos sessions or launch an Expert first.", "warning");
          return;
        }
        await runChangeModel(ctx, attached.agentId, parsed.modelId, opSignal, attached.agentName || attached.agentId);
        return;
      }
      if (parsed.kind === "attach") {
        await attachSession(ctx, parsed.agentId, opSignal);
        return;
      }
      if (parsed.kind === "subagent") {
        if (!isInteractiveTuiMainSession(ctx)) {
          ctx.ui?.notify?.("Opening a Cosmos session as an OMP subagent requires an interactive TUI main session.", "warning");
          return;
        }
        const validAgentId = validateRequiredId(parsed.agentId, "agentId");
        const settings = loadSettings(ctx);
        const transport = await getTransport(ctx, settings);
        const agent = await getAgent(transport, validAgentId, opSignal);
        if (opSignal.aborted) return;
        const recentRes = await getMessages(transport, {
          agentId: agent.agentId,
          limit: settings.defaultListLimit,
          signal: opSignal,
        }).catch(() => undefined);
        if (opSignal.aborted) return;
        await runOpenAsSubagent(agent, {
          deps: flowDeps,
          ctx,
          opSignal,
          transport,
          settings,
          initialMessages: recentRes?.messages,
        });
        return;
      }
      if (parsed.kind === "launch") {
        await runStandaloneLaunch(flowDeps, ctx, opSignal);
        return;
      }
      if (parsed.kind === "rename") {
        const attached = runtime.getAttachment();
        if (!attached?.agentId) {
          ctx.ui?.notify?.("No attached Cosmos session to rename. Attach one via /cosmos sessions or pass /cosmos attach <agentId> first.", "warning");
          return;
        }
        await runRenameSession(flowDeps, ctx, attached.agentId, parsed.newName, opSignal, attached.agentName);
        return;
      }
      if (parsed.kind === "tags") {
        await runSessionTagsCommand(parsed.agentId, ctx, opSignal);
        return;
      }
      if (parsed.kind === "mcp-request") {
        const rawMcpArgs = [parsed.agentId, parsed.mcpConfigId].filter((v): v is string => Boolean(v)).join(" ") || undefined;
        await runRequestMcpCommand(rawMcpArgs, ctx, opSignal);
        return;
      }
      if (parsed.kind === "refresh-git") {
        await runRefreshGitCommand(parsed.agentId, ctx, opSignal);
        return;
      }
      if (parsed.kind === "archive") {
        const targetId = parsed.agentId ?? runtime.getAttachment()?.agentId;
        if (!targetId) {
          ctx.ui?.notify?.("No Cosmos session specified or attached. Usage: /cosmos archive [agentId]", "warning");
          return;
        }
        await runArchiveSession(flowDeps, ctx, targetId, true, opSignal);
        return;
      }
      if (parsed.kind === "unarchive") {
        await runArchiveSession(flowDeps, ctx, parsed.agentId, false, opSignal);
        return;
      }
      if (parsed.kind === "delete") {
        await runDeleteSession(flowDeps, ctx, parsed.agentId, opSignal);
        return;
      }
      if (parsed.kind === "pin") {
        const targetId = parsed.agentId ?? runtime.getAttachment()?.agentId;
        if (!targetId) {
          ctx.ui?.notify?.("No Cosmos session specified or attached. Usage: /cosmos pin [agentId]", "warning");
          return;
        }
        await runPinSession(flowDeps, ctx, targetId, true, opSignal);
        return;
      }
      if (parsed.kind === "unpin") {
        const targetId = parsed.agentId ?? runtime.getAttachment()?.agentId;
        if (!targetId) {
          ctx.ui?.notify?.("No Cosmos session specified or attached. Usage: /cosmos unpin [agentId]", "warning");
          return;
        }
        await runPinSession(flowDeps, ctx, targetId, false, opSignal);
        return;
      }
      if (parsed.kind === "upload") {
        await runUploadFile(parsed.filePath, ctx, flowDeps, opSignal);
        return;
      }
      if (parsed.kind === "webhook_set_secret") {
        await runSetWebhookSecretFlow(parsed.webhookId, ctx, flowDeps, {
          fromFile: parsed.fromFile,
          opSignal,
        });
        return;
      }
      if (parsed.kind === "network_install_token") {
        await runCreateNetworkInstallTokenFlow(parsed.tunnelId, ctx, flowDeps, opSignal);
        return;
      }
      if (!ctx.hasUI) {
        ctx.ui?.notify?.(`Interactive /cosmos ${parsed.kind} requires a UI. Use /cosmos status, attach, or detach.`, "warning");
        return;
      }
      if (parsed.kind === "hub") {
        await openHub(ctx, opSignal);
        return;
      }
      if (parsed.kind === "spaces") {
        await browseSpaces(flowDeps, ctx, opSignal);
        return;
      }
      if (parsed.kind === "projects") {
        await browseProjects(flowDeps, ctx, opSignal);
        return;
      }
      if (parsed.kind === "groups") {
        await browseGroups(flowDeps, ctx, opSignal);
        return;
      }
      if (parsed.kind === "experts") {
        await browseExperts(ctx, parsed.query, opSignal);
        return;
      }
      if (parsed.kind === "sessions") {
        await browseSessions(ctx, parsed.filter, opSignal);
        return;
      }
      if (parsed.kind === "skills") {
        await browseSkills(ctx, flowDeps, parsed.query, opSignal);
        return;
      }
      if (parsed.kind === "triggers") {
        await browseTriggers(ctx, flowDeps, opSignal);
        return;
      }
      if (parsed.kind === "events") {
        await browseEvents(ctx, flowDeps, parsed.source, opSignal);
        return;
      }
      if (parsed.kind === "workflows") {
        await browseWorkflows(ctx, flowDeps, undefined, opSignal);
        return;
      }
      if (parsed.kind === "webhooks") {
        await browseWebhooks(ctx, flowDeps, opSignal);
        return;
      }
      if (parsed.kind === "integrations") {
        await browseIntegrations(ctx, flowDeps, opSignal);
        return;
      }
      if (parsed.kind === "envs") {
        await browseEnvironments(flowDeps, ctx, opSignal);
        return;
      }
      if (parsed.kind === "tunnels") {
        await browseTunnels(flowDeps, ctx, opSignal, parsed.agentId);
        return;
      }
      if (parsed.kind === "networks") {
        await browseNetworks(flowDeps, ctx, opSignal);
        return;
      }
      if (parsed.kind === "vfs") {
        await browseVfs(ctx, opSignal, parsed.args);
        return;
      }
      if (parsed.kind === "kb") {
        await browseKb(ctx, opSignal, parsed.args);
        return;
      }
      await browseResidents(ctx, opSignal);
    } catch (err) {
      if (opSignal.aborted) {
        ctx.ui?.notify?.("Cosmos operation cancelled.", "info");
        return;
      }
      ctx.ui?.notify?.(`Cosmos error: ${sanitizeCosmosErrorMessage(err)}`, "error");
    }
  };
}
