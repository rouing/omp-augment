/**
 * @module cosmos/ui/hub
 * Declarative `/cosmos` command table, hub menu, autocomplete, native message renderers,
 * read-only link inspectors, and top-level command handler factory.
 */

import { resolveAugmentCredentials } from "../../shared/auth.ts";
import {
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  type CosmosTransport,
} from "../client-core.ts";
import { getAgent } from "../client/agents.ts";
import { cleanOneLine } from "../format.ts";
import { assertMainSession, isInteractiveTuiMainSession } from "../guards.ts";
import { loadCosmosSettings, type CosmosSettings } from "../settings.ts";
import {
  resolveRuntimeHelpers,
  validateRequiredId,
  type CosmosDefaultTransportFactory,
} from "../tools-shared.ts";
import { isRecord, type CosmosAttachmentEntry } from "../types.ts";
import {
  NO_FILTER_VALUE,
  formatCosmosStatusLines,
  pickFromList,
  resolveUiSpaceId,
  type CosmosAutocompleteItemLike,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosMessageThemeLike,
  type CosmosUiFlowDeps,
  type CosmosUiRuntime,
} from "../ui-core.ts";
import {
  checkCosmosShortcutConflict,
  graphemeDisplayWidth,
  measureDisplayWidth,
  type CosmosLinkInspectors,
} from "../ux.ts";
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
} from "./env-net.ts";
import {
  createExpertsResidentsFlows,
  formatExpertListItem,
  inspectCosmosExpert,
  loadAllExperts,
} from "./experts-residents.ts";
import {
  browseGroups,
  browseProjects,
  browseSpaces,
  inspectCosmosGroup,
  inspectCosmosProject,
} from "./org.ts";
import {
  ATTACHED_HINT,
  createAttachedMessageDispatcher,
  createBackgroundPollStarter,
  createPollRunner,
  createSessionFlows,
  inspectCosmosSession,
  promptMessage,
  runArchiveSession,
  runDeleteSession,
  runOpenAsSubagent,
  runPinSession,
  runRenameSession,
  runStandaloneLaunch,
  runUploadFile,
  type AttachedMessageDispatcher,
} from "./sessions.ts";
import { createVfsKbFlows, inspectCosmosVfsFile } from "./vfs-kb.ts";

const GRAPHEME_SEGMENTER = new Intl.Segmenter(undefined, { granularity: "grapheme" });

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

type InvalidCommand = Extract<ParsedCosmosCommand, { kind: "invalid" }>;

function invalid(reason: string): InvalidCommand {
  return { kind: "invalid", reason, usage: COSMOS_COMMAND_USAGE };
}

function splitFirstToken(text: string): [string, string] {
  const trimmed = text.trim();
  const idx = trimmed.search(/\s/);
  if (idx === -1) return [trimmed, ""];
  return [trimmed.slice(0, idx), trimmed.slice(idx).trim()];
}

function stripMatchingQuotes(value: string): string {
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return value.slice(1, -1).trim();
    }
  }
  return value;
}

function parseNoArgs<K extends ParsedCosmosCommand["kind"]>(
  name: string,
  kind: K,
): (rest: string) => ParsedCosmosCommand {
  return (rest) =>
    rest.length > 0
      ? invalid(`${name} does not accept extra arguments.`)
      : ({ kind } as ParsedCosmosCommand);
}

function parseOptionalSingleToken(
  name: string,
  argName: string,
  build: (value?: string) => ParsedCosmosCommand,
): (rest: string) => ParsedCosmosCommand {
  return (rest) => {
    if (/\s/.test(rest)) return invalid(`${name} accepts at most one <${argName}>.`);
    return build(rest.length > 0 ? rest : undefined);
  };
}

function parseRequiredSingleToken(
  name: string,
  argName: string,
  build: (value: string) => ParsedCosmosCommand,
): (rest: string) => ParsedCosmosCommand {
  return (rest) => {
    if (rest.length === 0 || /\s/.test(rest))
      return invalid(`${name} requires exactly one <${argName}>.`);
    return build(rest);
  };
}

function parseWebhookFromFile(
  afterId: string,
): { ok: true; fromFile: string } | { ok: false; reason: string } {
  const [flag, rawRest] = splitFirstToken(afterId);
  if (flag !== "--from-file") {
    return {
      ok: false,
      reason:
        "Invalid arguments for webhooks set-secret. Expected: webhooks set-secret <webhookId> [--from-file <path>].",
    };
  }
  const quote = rawRest[0];
  if (quote === '"' || quote === "'") {
    const closeIdx = rawRest.indexOf(quote, 1);
    if (closeIdx === -1)
      return { ok: false, reason: "webhooks set-secret --from-file has an unclosed quote." };
    if (rawRest.slice(closeIdx + 1).trim().length > 0) {
      return { ok: false, reason: "webhooks set-secret accepts only --from-file <path>." };
    }
    const quotedPath = rawRest.slice(1, closeIdx).trim();
    return quotedPath.length > 0
      ? { ok: true, fromFile: quotedPath }
      : { ok: false, reason: "webhooks set-secret --from-file requires a <path>." };
  }
  if (rawRest.split(/\s+/).some((tok) => tok.length > 1 && tok.startsWith("-"))) {
    return {
      ok: false,
      reason: "webhooks set-secret --from-file requires a <path> (and accepts no extra flags).",
    };
  }
  return rawRest.length > 0
    ? { ok: true, fromFile: rawRest }
    : { ok: false, reason: "webhooks set-secret --from-file requires a <path>." };
}

function parseWebhooksArgs(rest: string): ParsedCosmosCommand {
  if (rest.length === 0) return { kind: "webhooks" };
  const [action, actionRest] = splitFirstToken(rest);
  if (action.toLowerCase() !== "set-secret") {
    return invalid(
      "Unknown webhooks subcommand. Expected: webhooks set-secret <webhookId> [--from-file <path>].",
    );
  }
  const [webhookId, afterId] = splitFirstToken(actionRest);
  if (webhookId.length === 0 || webhookId.startsWith("-")) {
    return invalid("webhooks set-secret requires a <webhookId>.");
  }
  if (afterId.length === 0) return { kind: "webhook_set_secret", webhookId };
  const parsedFile = parseWebhookFromFile(afterId);
  return parsedFile.ok
    ? { kind: "webhook_set_secret", webhookId, fromFile: parsedFile.fromFile }
    : invalid(parsedFile.reason);
}

function parseNetworksArgs(rest: string): ParsedCosmosCommand {
  if (rest.length === 0) return { kind: "networks" };
  const [action, actionRest] = splitFirstToken(rest);
  if (action.toLowerCase() !== "install-token") {
    return invalid("Unknown networks subcommand. Expected: networks install-token <tunnelId>.");
  }
  if (actionRest.length === 0 || /\s/.test(actionRest)) {
    return invalid("networks install-token requires exactly one <tunnelId>.");
  }
  return { kind: "network_install_token", tunnelId: actionRest };
}

function parseMcpRequestArgs(rest: string): ParsedCosmosCommand {
  const tokens = rest.length > 0 ? rest.split(/\s+/).filter((t) => t.length > 0) : [];
  if (tokens.length > 2) return invalid("mcp-request accepts at most <agentId> and <mcpConfigId>.");
  return {
    kind: "mcp-request",
    ...(tokens[0] ? { agentId: tokens[0] } : {}),
    ...(tokens[1] ? { mcpConfigId: tokens[1] } : {}),
  };
}

type ValidCosmosCommand = Exclude<ParsedCosmosCommand, { kind: "invalid" }>;
type CommandOf<K extends ValidCosmosCommand["kind"]> = Extract<ValidCosmosCommand, { kind: K }>;
type HubSection = "sessions" | "experts" | "automation" | "infra" | "attached" | "status";
type AttachedCosmosEntry = CosmosAttachmentEntry & { readonly agentId: string };

interface CosmosCommandAction<K extends ValidCosmosCommand["kind"] = ValidCosmosCommand["kind"]> {
  readonly kind: K;
  readonly requiresUi: boolean;
  readonly directNoSignal?: boolean;
  readonly run: (
    parsed: CommandOf<K>,
    env: CommandEnv,
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
  ) => Promise<void> | void;
}

type AnyCosmosCommandAction = {
  [K in ValidCosmosCommand["kind"]]: CosmosCommandAction<K>;
}[ValidCosmosCommand["kind"]];

type CosmosHubMeta<K extends ValidCosmosCommand["kind"]> =
  | {
      readonly section: Exclude<HubSection, "attached">;
      readonly order: number;
      readonly label: string;
      readonly description?: string;
      readonly requiresCanSend?: boolean;
      readonly defaultParsed: CommandOf<K>;
      readonly run?: undefined;
    }
  | {
      readonly section: Exclude<HubSection, "attached">;
      readonly order: number;
      readonly label: string;
      readonly description?: string;
      readonly requiresCanSend?: boolean;
      readonly defaultParsed?: undefined;
      readonly run: (
        env: CommandEnv,
        ctx: CosmosCommandContextLike,
        opSignal: AbortSignal,
      ) => Promise<void> | void;
    }
  | {
      readonly section: "attached";
      readonly order: number;
      readonly label: string;
      readonly description?: string | ((attached: AttachedCosmosEntry) => string);
      readonly requiresCanSend?: boolean;
      readonly buildParsed: (attached: AttachedCosmosEntry) => CommandOf<K>;
      readonly run?: undefined;
    }
  | {
      readonly section: "attached";
      readonly order: number;
      readonly label: string;
      readonly description?: string | ((attached: AttachedCosmosEntry) => string);
      readonly requiresCanSend?: boolean;
      readonly buildParsed?: undefined;
      readonly run: (
        env: CommandEnv,
        ctx: CosmosCommandContextLike,
        opSignal: AbortSignal,
        attached: AttachedCosmosEntry,
      ) => Promise<void> | void;
    };

function defineAction<const K extends ValidCosmosCommand["kind"]>(
  spec: CosmosCommandAction<K>,
): CosmosCommandAction<K> {
  return spec;
}

function defineCommand<
  const K extends ValidCosmosCommand["kind"],
  const Sub extends readonly AnyCosmosCommandAction[] = readonly [],
>(spec: {
  readonly name: string;
  readonly usage: string;
  readonly description: string;
  readonly parse: (rest: string) => ParsedCosmosCommand;
  readonly kind: K;
  readonly requiresUi: boolean;
  readonly directNoSignal?: boolean;
  readonly run: CosmosCommandAction<K>["run"];
  readonly subActions?: Sub;
  readonly hub?: CosmosHubMeta<K> | readonly CosmosHubMeta<K>[];
}) {
  return spec;
}

async function runAttachedOrTargetAction(
  parsed: CommandOf<"archive" | "pin" | "unpin">,
  env: CommandEnv,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const targetId = parsed.agentId ?? env.runtime.getAttachment()?.agentId;
  if (!targetId) {
    ctx.ui?.notify?.(
      `No Cosmos session specified or attached. Usage: /cosmos ${parsed.kind} [agentId]`,
      "warning",
    );
    return;
  }
  if (parsed.kind === "archive") {
    await runArchiveSession(env.flowDeps, ctx, targetId, true, opSignal);
    return;
  }
  await runPinSession(env.flowDeps, ctx, targetId, parsed.kind === "pin", opSignal);
}

async function runSubagentCommand(
  parsed: CommandOf<"subagent">,
  env: CommandEnv,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Opening a Cosmos session as an OMP subagent requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(parsed.agentId, "agentId");
  const settings = env.loadSettings(ctx);
  const transport = await env.getTransport(ctx, settings);
  const agent = await getAgent(transport, validAgentId, opSignal);
  if (!opSignal.aborted) {
    await runOpenAsSubagent(agent, { deps: env.flowDeps, ctx, opSignal, transport, settings });
  }
}

async function runSendCommand(
  parsed: CommandOf<"send">,
  env: CommandEnv,
  ctx: CosmosCommandContextLike,
): Promise<void> {
  const attached = env.runtime.getAttachment();
  if (!attached?.agentId) {
    ctx.ui?.notify?.(
      "No attached Cosmos session. Attach one via /cosmos sessions or launch an Expert first.",
      "warning",
    );
    return;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Sending messages via /cosmos send requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  await env.dispatchAttachedMessage(attached, parsed.message, ctx);
}

const COSMOS_COMMANDS = [
  defineCommand({
    name: "spaces",
    usage: "spaces",
    description: "Browse, create, rename, delete, or select active Cosmos Space filter",
    parse: parseNoArgs("spaces", "spaces"),
    kind: "spaces",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseSpaces(env.flowDeps, ctx, s),
    hub: {
      section: "infra",
      order: 4,
      label: "Spaces",
      description:
        "[Infrastructure & Org] Browse, create, rename, delete, or select active Space filter",
      defaultParsed: { kind: "spaces" },
    },
  }),
  defineCommand({
    name: "projects",
    usage: "projects",
    description: "Browse, create, manage agents, or delete Cosmos Projects",
    parse: parseNoArgs("projects", "projects"),
    kind: "projects",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseProjects(env.flowDeps, ctx, s),
    hub: {
      section: "infra",
      order: 5,
      label: "Projects",
      description:
        "[Infrastructure & Org] Browse, create, manage agents, or delete Cosmos Projects",
      defaultParsed: { kind: "projects" },
    },
  }),
  defineCommand({
    name: "groups",
    usage: "groups",
    description: "Browse, create, edit, delete, or manage Cosmos Group members",
    parse: parseNoArgs("groups", "groups"),
    kind: "groups",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseGroups(env.flowDeps, ctx, s),
    hub: {
      section: "infra",
      order: 6,
      label: "Groups",
      description:
        "[Infrastructure & Org] Browse, create, edit, delete, or manage Cosmos Group members",
      defaultParsed: { kind: "groups" },
    },
  }),
  defineCommand({
    name: "experts",
    usage: "experts [query]",
    description: "Browse or launch Cosmos Experts",
    parse: (r) => (r.length > 0 ? { kind: "experts", query: r } : { kind: "experts" }),
    kind: "experts",
    requiresUi: true,
    run: (p, env, ctx, s) => env.browseExperts(ctx, p.query, s),
    hub: {
      section: "experts",
      order: 1,
      label: "Browse Experts",
      description: "[Experts & Residents] Inspect posture or launch a cloud Expert",
      defaultParsed: { kind: "experts" },
    },
  }),
  defineCommand({
    name: "sessions",
    usage: "sessions [filter]",
    description: "Browse, view, attach, or message cloud sessions",
    parse: (r) => (r.length > 0 ? { kind: "sessions", filter: r } : { kind: "sessions" }),
    kind: "sessions",
    requiresUi: true,
    run: (p, env, ctx, s) => env.browseSessions(ctx, p.filter, s),
    hub: [
      {
        section: "sessions",
        order: 1,
        label: "Browse Cloud Sessions",
        description: "[Sessions & Files] View transcript, attach, or send message",
        defaultParsed: { kind: "sessions" },
      },
      {
        section: "sessions",
        order: 3,
        label: "Filter Cloud Sessions",
        description: "[Sessions & Files] Include archived sessions or filter by Expert",
        run: (env, c, s) => env.promptSessionFilters(c, s),
      },
      {
        section: "attached",
        order: 1,
        label: "Attached: View transcript",
        description: (a) => cleanOneLine(a.agentName || a.agentId, a.agentId, 50),
        run: (env, c, s, a) => env.viewTranscript(c, a.agentId, s),
      },
      {
        section: "attached",
        order: 2,
        label: "Attached: Refresh",
        description: "Fetch latest status from Cosmos",
        run: (env, c, s, a) => env.refreshAttachedSession(c, a, s),
      },
    ],
  }),
  defineCommand({
    name: "residents",
    usage: "residents",
    description: "Browse Cosmos Residents and sessions",
    parse: parseNoArgs("residents", "residents"),
    kind: "residents",
    requiresUi: true,
    run: (_p, env, ctx, s) => env.browseResidents(ctx, s),
    hub: {
      section: "experts",
      order: 2,
      label: "Browse Residents",
      description: "[Experts & Residents] Inspect Residents and sessions",
      defaultParsed: { kind: "residents" },
    },
  }),
  defineCommand({
    name: "skills",
    usage: "skills [query]",
    description: "Browse, create, import, or update Cloud Skills",
    parse: (r) => (r.length > 0 ? { kind: "skills", query: r } : { kind: "skills" }),
    kind: "skills",
    requiresUi: true,
    run: (p, env, ctx, s) => browseSkills(ctx, env.flowDeps, p.query, s),
    hub: {
      section: "automation",
      order: 1,
      label: "Cloud Skills",
      description: "[Automation] Browse, create, import, or propose versions for skills",
      defaultParsed: { kind: "skills" },
    },
  }),
  defineCommand({
    name: "triggers",
    usage: "triggers",
    description: "Browse, create, edit, or delete Cloud Triggers",
    parse: parseNoArgs("triggers", "triggers"),
    kind: "triggers",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseTriggers(ctx, env.flowDeps, s),
    hub: {
      section: "automation",
      order: 2,
      label: "Cloud Triggers",
      description: "[Automation] Manage event sources (webhooks, schedules, integrations)",
      defaultParsed: { kind: "triggers" },
    },
  }),
  defineCommand({
    name: "events",
    usage: "events [source]",
    description: "Inspect recent Cloud Events",
    parse: (r) => (r.length > 0 ? { kind: "events", source: r } : { kind: "events" }),
    kind: "events",
    requiresUi: true,
    run: (p, env, ctx, s) => browseEvents(ctx, env.flowDeps, p.source, s),
    hub: {
      section: "automation",
      order: 3,
      label: "Cloud Events",
      description: "[Automation] Inspect recent redacted cloud events",
      defaultParsed: { kind: "events" },
    },
  }),
  defineCommand({
    name: "workflows",
    usage: "workflows",
    description: "Browse, create, edit, or delete Cloud Workflows",
    parse: parseNoArgs("workflows", "workflows"),
    kind: "workflows",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseWorkflows(ctx, env.flowDeps, s),
    hub: {
      section: "automation",
      order: 4,
      label: "Cloud Workflows",
      description: "[Automation] Browse, create, edit, or delete Cloud Workflows",
      defaultParsed: { kind: "workflows" },
    },
  }),
  defineCommand({
    name: "webhooks",
    usage: "webhooks [set-secret <webhookId> [--from-file <path>]]",
    description: "Browse webhooks or set a webhook secret",
    parse: parseWebhooksArgs,
    kind: "webhooks",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseWebhooks(ctx, env.flowDeps, s),
    subActions: [
      defineAction({
        kind: "webhook_set_secret",
        requiresUi: false,
        run: async (p, env, ctx, s) => {
          await runSetWebhookSecretFlow(p.webhookId, ctx, env.flowDeps, {
            fromFile: p.fromFile,
            opSignal: s,
          });
        },
      }),
    ],
    hub: {
      section: "automation",
      order: 5,
      label: "Cloud Webhooks",
      description: "[Automation] Browse webhooks, setup instructions, or set secrets",
      defaultParsed: { kind: "webhooks" },
    },
  }),
  defineCommand({
    name: "integrations",
    usage: "integrations",
    description: "Browse integrations, list Slack channels, or invoke actions",
    parse: parseNoArgs("integrations", "integrations"),
    kind: "integrations",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseIntegrations(ctx, env.flowDeps, s),
    hub: {
      section: "automation",
      order: 6,
      label: "Cloud Integrations",
      description: "[Automation] Browse integrations, list Slack channels, or invoke actions",
      defaultParsed: { kind: "integrations" },
    },
  }),
  defineCommand({
    name: "envs",
    usage: "envs",
    description: "Browse cloud environments, base images, daemon pools, and operations",
    parse: parseNoArgs("envs", "envs"),
    kind: "envs",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseEnvironments(env.flowDeps, ctx, s),
    hub: {
      section: "infra",
      order: 1,
      label: "Cloud Environments",
      description: "[Infrastructure & Org] Browse base images, daemon pools, and async operations",
      defaultParsed: { kind: "envs" },
    },
  }),
  defineCommand({
    name: "tunnels",
    usage: "tunnels [agentId]",
    description: "Browse, open, or close cloud tunnels for a session",
    parse: parseOptionalSingleToken("tunnels", "agentId", (agentId) =>
      agentId ? { kind: "tunnels", agentId } : { kind: "tunnels" },
    ),
    kind: "tunnels",
    requiresUi: true,
    run: (p, env, ctx, s) => browseTunnels(env.flowDeps, ctx, s, p.agentId),
    hub: {
      section: "infra",
      order: 2,
      label: "Cloud Tunnels",
      description: "[Infrastructure & Org] Browse, open, or close cloud tunnels",
      defaultParsed: { kind: "tunnels" },
    },
  }),
  defineCommand({
    name: "networks",
    usage: "networks [install-token <tunnelId>]",
    description: "Browse private networks, CAs, routes, and install tokens",
    parse: parseNetworksArgs,
    kind: "networks",
    requiresUi: true,
    run: (_p, env, ctx, s) => browseNetworks(env.flowDeps, ctx, s),
    subActions: [
      defineAction({
        kind: "network_install_token",
        requiresUi: false,
        run: async (p, env, ctx, s) => {
          await runCreateNetworkInstallTokenFlow(p.tunnelId, ctx, env.flowDeps, s);
        },
      }),
    ],
    hub: {
      section: "infra",
      order: 3,
      label: "Private Networks",
      description: "[Infrastructure & Org] Browse networks, CAs, routes, and install tokens",
      defaultParsed: { kind: "networks" },
    },
  }),
  defineCommand({
    name: "vfs",
    usage: "vfs [scope]",
    description: "Browse, read, version, upload, comment, or delete VFS files",
    parse: (r) => (r.length > 0 ? { kind: "vfs", args: r } : { kind: "vfs" }),
    kind: "vfs",
    requiresUi: true,
    run: (p, env, ctx, s) => env.browseVfs(ctx, s, p.args),
    hub: {
      section: "sessions",
      order: 4,
      label: "Files / VFS",
      description: "[Sessions & Files] Browse, read, version, upload, comment, or delete VFS files",
      defaultParsed: { kind: "vfs" },
    },
  }),
  defineCommand({
    name: "kb",
    usage: "kb [action]",
    description: "Inspect KB manifest, preview snapshot, or sync locally",
    parse: (r) => (r.length > 0 ? { kind: "kb", args: r } : { kind: "kb" }),
    kind: "kb",
    requiresUi: true,
    run: (p, env, ctx, s) => env.browseKb(ctx, s, p.args),
    hub: {
      section: "sessions",
      order: 5,
      label: "Knowledge Base",
      description: "[Sessions & Files] Inspect KB manifest, preview snapshot, or sync locally",
      defaultParsed: { kind: "kb" },
    },
  }),
  defineCommand({
    name: "launch",
    usage: "launch",
    description: "Launch a standalone Cosmos session on default environment",
    parse: parseNoArgs("launch", "launch"),
    kind: "launch",
    requiresUi: false,
    run: (_p, env, ctx, s) => runStandaloneLaunch(env.flowDeps, ctx, s),
    hub: {
      section: "sessions",
      order: 2,
      requiresCanSend: true,
      label: "Launch standalone session",
      description: "[Sessions & Files] Start a cloud session on the default Cosmos environment",
      defaultParsed: { kind: "launch" },
    },
  }),
  defineCommand({
    name: "attach",
    usage: "attach <agentId>",
    description: "Attach this OMP branch to a cloud session ID",
    parse: parseRequiredSingleToken("attach", "agentId", (agentId) => ({
      kind: "attach",
      agentId,
    })),
    kind: "attach",
    requiresUi: false,
    run: (p, env, ctx, s) => env.attachSession(ctx, p.agentId, s),
  }),
  defineCommand({
    name: "subagent",
    usage: "subagent <agentId>",
    description: "Open a Cosmos session as a native OMP agent:// subagent",
    parse: parseRequiredSingleToken("subagent", "agentId", (agentId) => ({
      kind: "subagent",
      agentId,
    })),
    kind: "subagent",
    requiresUi: false,
    run: runSubagentCommand,
  }),
  defineCommand({
    name: "send",
    usage: "send <message>",
    description: "Send a message to the attached Cosmos session",
    parse: (r) =>
      r.length > 0 ? { kind: "send", message: r } : invalid("send requires a <message>."),
    kind: "send",
    requiresUi: false,
    directNoSignal: true,
    run: (p, env, ctx) => runSendCommand(p, env, ctx),
    hub: {
      section: "attached",
      order: 3,
      label: "Attached: Send message",
      requiresCanSend: true,
      run: (env, c, s, a) => env.runSendFollowUp(c, a.agentId, s, a.agentName || a.agentId),
    },
  }),
  defineCommand({
    name: "model",
    usage: "model [modelId]",
    description: "Change the model for the attached Cosmos session",
    parse: parseOptionalSingleToken("model", "modelId", (modelId) =>
      modelId ? { kind: "model", modelId } : { kind: "model" },
    ),
    kind: "model",
    requiresUi: false,
    run: async (p, env, ctx, s) => {
      const attached = env.runtime.getAttachment();
      if (!attached?.agentId) {
        ctx.ui?.notify?.(
          "No attached Cosmos session. Attach one via /cosmos sessions or launch an Expert first.",
          "warning",
        );
        return;
      }
      await env.runChangeModel(
        ctx,
        attached.agentId,
        p.modelId,
        s,
        attached.agentName || attached.agentId,
      );
    },
    hub: {
      section: "attached",
      order: 4,
      label: "Attached: Change model",
      description: "Switch the model used by this Cosmos session",
      requiresCanSend: true,
      buildParsed: () => ({ kind: "model" }),
    },
  }),
  defineCommand({
    name: "rename",
    usage: "rename <newName>",
    description: "Rename the attached Cosmos session",
    parse: (r) =>
      r.length > 0 ? { kind: "rename", newName: r } : invalid("rename requires a <newName>."),
    kind: "rename",
    requiresUi: false,
    run: async (p, env, ctx, s) => {
      const attached = env.runtime.getAttachment();
      if (!attached?.agentId) {
        ctx.ui?.notify?.(
          "No attached Cosmos session to rename. Attach one via /cosmos sessions or pass /cosmos attach <agentId> first.",
          "warning",
        );
        return;
      }
      await runRenameSession(env.flowDeps, ctx, attached.agentId, p.newName, s, attached.agentName);
    },
  }),
  defineCommand({
    name: "tags",
    usage: "tags [agentId]",
    description: "Set or delete tags on a Cosmos session (defaults to attached)",
    parse: parseOptionalSingleToken("tags", "agentId", (agentId) =>
      agentId ? { kind: "tags", agentId } : { kind: "tags" },
    ),
    kind: "tags",
    requiresUi: false,
    run: (p, env, ctx, s) => env.runSessionTagsCommand(p.agentId, ctx, s),
    hub: {
      section: "attached",
      order: 5,
      label: "Attached: Manage tags",
      description: "Set or delete tags on the attached session",
      requiresCanSend: true,
      buildParsed: (a) => ({ kind: "tags", agentId: a.agentId }),
    },
  }),
  defineCommand({
    name: "mcp-request",
    usage: "mcp-request [agentId] [mcpConfigId]",
    description: "Request an MCP server for a Cosmos session",
    parse: parseMcpRequestArgs,
    kind: "mcp-request",
    requiresUi: false,
    run: (p, env, ctx, s) =>
      env.runRequestMcpCommand({ agentId: p.agentId, mcpConfigId: p.mcpConfigId }, ctx, s),
    hub: {
      section: "attached",
      order: 6,
      label: "Attached: Request MCP server",
      description: "Request an MCP server for the attached session",
      requiresCanSend: true,
      buildParsed: (a) => ({ kind: "mcp-request", agentId: a.agentId }),
    },
  }),
  defineCommand({
    name: "refresh-git",
    usage: "refresh-git [agentId]",
    description: "Refresh github.com credentials for a session or daemon VM",
    parse: parseOptionalSingleToken("refresh-git", "agentId", (agentId) =>
      agentId ? { kind: "refresh-git", agentId } : { kind: "refresh-git" },
    ),
    kind: "refresh-git",
    requiresUi: false,
    run: (p, env, ctx, s) => env.runRefreshGitCommand(p.agentId, ctx, s),
    hub: {
      section: "attached",
      order: 7,
      label: "Attached: Refresh git credentials",
      description: "Refresh github.com credentials for a session or daemon VM",
      requiresCanSend: true,
      buildParsed: (a) => ({ kind: "refresh-git", agentId: a.agentId }),
    },
  }),
  defineCommand({
    name: "archive",
    usage: "archive [agentId]",
    description: "Archive a Cosmos session (defaults to attached)",
    parse: parseOptionalSingleToken("archive", "agentId", (agentId) =>
      agentId ? { kind: "archive", agentId } : { kind: "archive" },
    ),
    kind: "archive",
    requiresUi: false,
    run: runAttachedOrTargetAction,
  }),
  defineCommand({
    name: "unarchive",
    usage: "unarchive <agentId>",
    description: "Unarchive a Cosmos session by ID",
    parse: parseRequiredSingleToken("unarchive", "agentId", (agentId) => ({
      kind: "unarchive",
      agentId,
    })),
    kind: "unarchive",
    requiresUi: false,
    run: (p, env, ctx, s) => runArchiveSession(env.flowDeps, ctx, p.agentId, false, s),
  }),
  defineCommand({
    name: "delete",
    usage: "delete <agentId>",
    description: "Permanently delete a Cosmos session (one-shot approval)",
    parse: parseRequiredSingleToken("delete", "agentId", (agentId) => ({
      kind: "delete",
      agentId,
    })),
    kind: "delete",
    requiresUi: false,
    run: (p, env, ctx, s) => runDeleteSession(env.flowDeps, ctx, p.agentId, s),
  }),
  defineCommand({
    name: "pin",
    usage: "pin [agentId]",
    description: "Pin a Cosmos session (defaults to attached)",
    parse: parseOptionalSingleToken("pin", "agentId", (agentId) =>
      agentId ? { kind: "pin", agentId } : { kind: "pin" },
    ),
    kind: "pin",
    requiresUi: false,
    run: runAttachedOrTargetAction,
  }),
  defineCommand({
    name: "unpin",
    usage: "unpin [agentId]",
    description: "Unpin a Cosmos session (defaults to attached)",
    parse: parseOptionalSingleToken("unpin", "agentId", (agentId) =>
      agentId ? { kind: "unpin", agentId } : { kind: "unpin" },
    ),
    kind: "unpin",
    requiresUi: false,
    run: runAttachedOrTargetAction,
  }),
  defineCommand({
    name: "upload",
    usage: "upload <filePath>",
    description: "Upload a local file (and send link if attached)",
    parse: (r) => {
      const filePath = stripMatchingQuotes(r);
      return filePath.length > 0
        ? { kind: "upload", filePath }
        : invalid("upload requires a <filePath>.");
    },
    kind: "upload",
    requiresUi: false,
    run: (p, env, ctx, s) => runUploadFile(p.filePath, ctx, env.flowDeps, s),
  }),
  defineCommand({
    name: "detach",
    usage: "detach",
    description: "Detach and cancel active Cosmos polling",
    parse: parseNoArgs("detach", "detach"),
    kind: "detach",
    requiresUi: false,
    directNoSignal: true,
    run: (_p, env, ctx) => env.detachSession(ctx),
    hub: {
      section: "attached",
      order: 8,
      label: "Attached: Detach",
      buildParsed: () => ({ kind: "detach" }),
    },
  }),
  defineCommand({
    name: "status",
    usage: "status",
    description: "Show attachment, Space filter, auth readiness, and settings",
    parse: parseNoArgs("status", "status"),
    kind: "status",
    requiresUi: false,
    directNoSignal: true,
    run: (_p, env, ctx) => env.showStatus(ctx),
    hub: {
      section: "status",
      order: 1,
      label: "Status",
      description: "Show attachment, Space filter, auth readiness, and settings",
      defaultParsed: { kind: "status" },
    },
  }),
] as const;

type AnyCommandSpec = (typeof COSMOS_COMMANDS)[number];
type CoveredCommandKind =
  | AnyCommandSpec["kind"]
  | (NonNullable<AnyCommandSpec["subActions"]>[number] extends { readonly kind: infer K }
      ? K
      : never);
type MissingCommandKinds = Exclude<ValidCosmosCommand["kind"], "hub" | CoveredCommandKind>;
// Compile-time check: every non-hub/non-invalid command kind must be registered in COSMOS_COMMANDS.
const _ALL_COMMAND_KINDS_COVERED: [MissingCommandKinds] extends [never]
  ? true
  : MissingCommandKinds = true;
void _ALL_COMMAND_KINDS_COVERED;

interface ErasedCommandAction {
  readonly requiresUi: boolean;
  readonly directNoSignal?: boolean;
  readonly run: (
    parsed: ValidCosmosCommand,
    env: CommandEnv,
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
  ) => Promise<void> | void;
}

const COMMAND_BY_NAME: ReadonlyMap<string, AnyCommandSpec> = new Map(
  COSMOS_COMMANDS.map((spec) => [spec.name, spec]),
);

const ACTION_BY_KIND: ReadonlyMap<ValidCosmosCommand["kind"], ErasedCommandAction> = (() => {
  const map = new Map<ValidCosmosCommand["kind"], ErasedCommandAction>();
  map.set("hub", {
    requiresUi: true,
    run: (_p, env, ctx, s) => openHub(env, ctx, s),
  });
  for (const spec of COSMOS_COMMANDS) {
    map.set(spec.kind, {
      requiresUi: spec.requiresUi,
      directNoSignal: spec.directNoSignal,
      run: spec.run as ErasedCommandAction["run"],
    });
    if ("subActions" in spec && spec.subActions) {
      for (const sub of spec.subActions) {
        map.set(sub.kind, {
          requiresUi: sub.requiresUi,
          directNoSignal: sub.directNoSignal,
          run: sub.run as ErasedCommandAction["run"],
        });
      }
    }
  }
  return map;
})();

/** Canonical usage summary derived from the declarative `COSMOS_COMMANDS` table. */
export const COSMOS_COMMAND_USAGE = `Usage: /cosmos [${COSMOS_COMMANDS.map((spec) => spec.usage).join(" | ")}]`;

/**
 * Returns matching top-level `/cosmos` subcommand completions for `argumentPrefix`,
 * or `null` once a space is present or no command matches.
 */
export function getCosmosCommandCompletions(
  argumentPrefix: string,
): CosmosAutocompleteItemLike[] | null {
  const trimmed = argumentPrefix.trimStart();
  if (trimmed.includes(" ")) return null;
  const lowered = trimmed.toLowerCase();
  const matches = COSMOS_COMMANDS.filter((item) => item.name.startsWith(lowered));
  return matches.length > 0
    ? matches.map((item) => ({ value: item.name, label: item.name, description: item.description }))
    : null;
}

/**
 * Parses raw `/cosmos` arguments into a discriminated `ParsedCosmosCommand`.
 * Blank input yields `{ kind: "hub" }`; unknown subcommands or bad arity yield `{ kind: "invalid" }`.
 */
export function parseCosmosCommandArgs(rawArgs: string): ParsedCosmosCommand {
  const trimmed = rawArgs.trim();
  if (trimmed.length === 0) return { kind: "hub" };
  const [rawSub, rest] = splitFirstToken(trimmed);
  const subcommand = rawSub.toLowerCase();
  const spec = COMMAND_BY_NAME.get(subcommand);
  if (!spec) return invalid(`Unknown subcommand: ${cleanOneLine(subcommand, "unknown", 40)}.`);
  return spec.parse(rest);
}

// Splits on newlines, expands tabs, and wraps by Unicode grapheme display width.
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
      const cellWidth = graphemeDisplayWidth(segment);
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
    const muted =
      trimmed.startsWith("[tool:") ||
      trimmed.startsWith("[tool_result") ||
      trimmed.startsWith("[thinking") ||
      trimmed.startsWith("[event:");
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

/**
 * Registers native OMP message renderers for `cosmos-user`, `cosmos-reply`, `cosmos-notice`,
 * and `cosmos-transcript` entries. No-op when `pi.registerMessageRenderer` is absent.
 */
export function registerCosmosMessageRenderers(pi: CosmosCommandApiLike): void {
  if (typeof pi.registerMessageRenderer !== "function") return;

  pi.registerMessageRenderer("cosmos-user", (message, _options, theme) => ({
    render: (width: number) =>
      renderCosmosUserRows(
        typeof message.content === "string" ? message.content : "",
        width,
        theme,
      ),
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
      const header =
        typeof details?.header === "string"
          ? details.header
          : typeof message.content === "string"
            ? message.content
            : "";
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
        if (
          (rawItem.role === "user" || rawItem.role === "assistant") &&
          typeof rawItem.text === "string"
        ) {
          items.push({ role: rawItem.role, text: rawItem.text });
        }
      }
      if (items.length > 0 && header.length > 0) out.push("");
      for (const item of items) {
        out.push(
          ...(item.role === "user"
            ? [...renderCosmosUserRows(item.text, safeWidth, theme), ""]
            : renderCosmosReplyRows(item.text, undefined, safeWidth, theme)),
        );
      }
      return out;
    },
  }));
}

/**
 * Creates strictly read-only link inspectors for `cosmos:<kind>/<id>` and `cosmos:vfs/...` links,
 * bound to `runtime.getLifecycleSignal()` so in-flight inspections abort on session teardown.
 */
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
    inspectSkill: (id, ctx) => inspectCosmosSkill(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectEventSource: (id, ctx) =>
      inspectCosmosEventSource(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectWorkflow: (id, ctx) =>
      inspectCosmosWorkflow(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectWebhook: (id, ctx) => inspectCosmosWebhook(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectProject: (id, ctx) => inspectCosmosProject(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectGroup: (id, ctx) => inspectCosmosGroup(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectNetwork: (id, ctx) => inspectCosmosNetwork(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectEnvironment: (id, ctx) =>
      inspectCosmosEnvironment(deps, ctx, id, runtime.getLifecycleSignal()),
    inspectVfsFile: (target, ctx) =>
      inspectCosmosVfsFile(deps, ctx, target, runtime.getLifecycleSignal()),
  };
}

async function showCosmosStatus(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
  ctx: CosmosCommandContextLike,
): Promise<void> {
  const { settings, sources } = runtime.loadSettings
    ? runtime.loadSettings(ctx)
    : loadCosmosSettings({ cwd: ctx?.cwd });
  let authenticated: boolean;
  try {
    authenticated = runtime.checkAuth
      ? await runtime.checkAuth(ctx)
      : (await resolveAugmentCredentials(ctx.modelRegistry), true);
  } catch {
    authenticated = false;
  }
  let activeSpaceId: string | undefined;
  try {
    const override = runtime.getSelectedSpaceId?.();
    const resolved = resolveUiSpaceId(settings, runtime);
    if (resolved)
      activeSpaceId = override !== undefined ? `${cleanOneLine(resolved)} (override)` : resolved;
    else if (override !== undefined) activeSpaceId = "all spaces (override)";
  } catch (err) {
    activeSpaceId = `invalid (${sanitizeCosmosErrorMessage(err)})`;
  }
  const shortcutCheck = checkCosmosShortcutConflict(
    pi,
    runtime.registeredShortcut !== undefined
      ? { ...settings, hubShortcut: runtime.registeredShortcut }
      : settings,
  );
  const shortcutStatus =
    shortcutCheck.shortcut.length === 0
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
}

interface HubEntry {
  readonly label: string;
  readonly description?: string;
  readonly run: (ctx: CosmosCommandContextLike, opSignal: AbortSignal) => Promise<void> | void;
}

interface CommandEnv {
  readonly runtime: CosmosUiRuntime;
  readonly loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  readonly getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  readonly dispatchAttachedMessage: AttachedMessageDispatcher;
  readonly flowDeps: CosmosUiFlowDeps;
  readonly attachSession: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
  ) => Promise<void>;
  readonly viewTranscript: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
  ) => Promise<void>;
  readonly refreshAttachedSession: (
    ctx: CosmosCommandContextLike,
    attached: CosmosAttachmentEntry,
    opSignal: AbortSignal,
  ) => Promise<void>;
  readonly detachSession: (ctx: CosmosCommandContextLike) => void;
  readonly runSendFollowUp: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
    initialLabel?: string,
  ) => Promise<void>;
  readonly runChangeModel: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    modelId: string | undefined,
    opSignal: AbortSignal,
    label?: string,
  ) => Promise<void>;
  readonly runSessionTagsCommand: (
    args: string | undefined,
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
  ) => Promise<void>;
  readonly runRequestMcpCommand: (
    args: { readonly agentId?: string; readonly mcpConfigId?: string } | undefined,
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
  ) => Promise<void>;
  readonly runRefreshGitCommand: (
    args: string | undefined,
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
  ) => Promise<void>;
  readonly browseSessions: (
    ctx: CosmosCommandContextLike,
    filter: string | undefined,
    opSignal: AbortSignal,
  ) => Promise<void>;
  readonly promptSessionFilters: (
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
  ) => Promise<void>;
  readonly browseExperts: (
    ctx: CosmosCommandContextLike,
    query: string | undefined,
    opSignal: AbortSignal,
  ) => Promise<void>;
  readonly browseResidents: (ctx: CosmosCommandContextLike, opSignal: AbortSignal) => Promise<void>;
  readonly browseVfs: (
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
    args?: string,
  ) => Promise<void>;
  readonly browseKb: (
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
    args?: string,
  ) => Promise<void>;
  readonly showStatus: (ctx: CosmosCommandContextLike) => Promise<void>;
}

const HUB_SECTION_ORDER: readonly HubSection[] = [
  "sessions",
  "experts",
  "automation",
  "infra",
  "attached",
  "status",
];

type AnyHubMeta = {
  [K in ValidCosmosCommand["kind"]]: CosmosHubMeta<K>;
}[ValidCosmosCommand["kind"]];

function materializeHubEntry(
  hub: AnyHubMeta,
  commandRun: ErasedCommandAction["run"],
  env: CommandEnv,
  attached: AttachedCosmosEntry | null,
): HubEntry | undefined {
  if (hub.section === "attached") {
    if (!attached) return undefined;
    const description =
      typeof hub.description === "function" ? hub.description(attached) : hub.description;
    return {
      label: hub.label,
      ...(description ? { description } : {}),
      run: hub.run
        ? (c, s) => hub.run(env, c, s, attached)
        : (c, s) => commandRun(hub.buildParsed(attached), env, c, s),
    };
  }
  return {
    label: hub.label,
    ...(hub.description ? { description: hub.description } : {}),
    run: hub.run
      ? (c, s) => hub.run(env, c, s)
      : (c, s) => commandRun(hub.defaultParsed, env, c, s),
  };
}

function collectHubSection(
  section: HubSection,
  env: CommandEnv,
  canSend: boolean,
  attached: AttachedCosmosEntry | null,
): HubEntry[] {
  if (section === "attached" && !attached) return [];
  const items: Array<{ readonly order: number; readonly entry: HubEntry }> = [];
  for (const spec of COSMOS_COMMANDS) {
    if (!("hub" in spec) || !spec.hub) continue;
    const hubSpecs: readonly AnyHubMeta[] = Array.isArray(spec.hub)
      ? spec.hub
      : [spec.hub as AnyHubMeta];
    const commandRun = spec.run as ErasedCommandAction["run"];
    for (const hub of hubSpecs) {
      if (hub.section !== section) continue;
      if (hub.requiresCanSend && !canSend) continue;
      const entry = materializeHubEntry(hub, commandRun, env, attached);
      if (entry) items.push({ order: hub.order, entry });
    }
  }
  return items.sort((a, b) => a.order - b.order).map((item) => item.entry);
}

function buildHubEntries(env: CommandEnv, ctx: CosmosCommandContextLike): HubEntry[] {
  const rawAttached = env.runtime.getAttachment();
  const attached: AttachedCosmosEntry | null = rawAttached?.agentId
    ? {
        ...rawAttached,
        action: "sync",
        agentId: rawAttached.agentId,
        updatedAt: rawAttached.updatedAt ?? "",
      }
    : null;
  const canSend = isInteractiveTuiMainSession(ctx);
  return HUB_SECTION_ORDER.flatMap((section) => collectHubSection(section, env, canSend, attached));
}

async function openHub(
  env: CommandEnv,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const entries = buildHubEntries(env, ctx);
  const items: Array<CosmosListItem<HubEntry>> = entries.map((entry) => ({
    label: entry.label,
    ...(entry.description ? { description: entry.description } : {}),
    value: entry,
  }));
  const picked = await pickFromList(ctx, "Augment Cosmos", items, {
    noun: "actions",
    signal: opSignal,
    filterThreshold: NO_FILTER_VALUE,
  });
  if (!picked || opSignal.aborted) return;
  await picked.run(ctx, opSignal);
}

async function executeCosmosCommand(
  rawArgs: string,
  env: CommandEnv,
  ctx: CosmosCommandContextLike,
): Promise<void> {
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
  const action = ACTION_BY_KIND.get(parsed.kind);
  if (!action) {
    ctx.ui?.notify?.(
      `Unknown subcommand: ${cleanOneLine(parsed.kind, "unknown", 40)}.\n${COSMOS_COMMAND_USAGE}`,
      "warning",
    );
    return;
  }
  const opSignal = env.runtime.getLifecycleSignal();
  if (action.directNoSignal) {
    await action.run(parsed, env, ctx, opSignal);
    return;
  }
  if (action.requiresUi && !ctx.hasUI) {
    ctx.ui?.notify?.(
      `Interactive /cosmos ${parsed.kind} requires a UI. Use /cosmos status, attach, or detach.`,
      "warning",
    );
    return;
  }
  try {
    await action.run(parsed, env, ctx, opSignal);
  } catch (err) {
    if (opSignal.aborted) {
      ctx.ui?.notify?.("Cosmos operation cancelled.", "info");
      return;
    }
    ctx.ui?.notify?.(`Cosmos error: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

/**
 * Assembles the `/cosmos` command handler wired to session, VFS/KB, Experts/Residents,
 * and attached-message dispatch flows using `runtime` and `defaultTransportFactory`.
 */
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
  const dispatchAttachedMessage = createAttachedMessageDispatcher(
    pi,
    runtime,
    defaultTransportFactory,
  );
  const runPoll = createPollRunner(pi, runtime);
  const startBackgroundPoll = createBackgroundPollStarter(runPoll);
  const sessionFlows = createSessionFlows({
    pi,
    runtime,
    loadSettings,
    getTransport,
    runPoll,
    startBackgroundPoll,
    loadAllExperts,
    formatExpertListItem,
  });
  const { browseVfs, browseKb } = createVfsKbFlows(sessionFlows.flowDeps);
  const { browseExperts, browseResidents } = createExpertsResidentsFlows({
    pi,
    runtime,
    loadSettings,
    getTransport,
    startBackgroundPoll,
    flowDeps: sessionFlows.flowDeps,
    attachedHint: ATTACHED_HINT,
    promptMessage,
    attachSession: sessionFlows.attachSession,
    showSessionActions: sessionFlows.showSessionActions,
  });
  const env: CommandEnv = {
    runtime,
    loadSettings,
    getTransport,
    dispatchAttachedMessage,
    flowDeps: sessionFlows.flowDeps,
    attachSession: sessionFlows.attachSession,
    viewTranscript: sessionFlows.viewTranscript,
    refreshAttachedSession: sessionFlows.refreshAttachedSession,
    detachSession: sessionFlows.detachSession,
    runSendFollowUp: sessionFlows.runSendFollowUp,
    runChangeModel: sessionFlows.runChangeModel,
    runSessionTagsCommand: sessionFlows.runSessionTagsCommand,
    runRequestMcpCommand: sessionFlows.runRequestMcpCommand,
    runRefreshGitCommand: sessionFlows.runRefreshGitCommand,
    browseSessions: sessionFlows.browseSessions,
    promptSessionFilters: sessionFlows.promptSessionFilters,
    browseExperts,
    browseResidents,
    browseVfs,
    browseKb,
    showStatus: (ctx) => showCosmosStatus(pi, runtime, ctx),
  };
  return (rawArgs, ctx) => executeCosmosCommand(rawArgs, env, ctx);
}
