// UI domain module: Cloud Skills, Event Sources/Triggers, Cloud Events, Workflows, Webhooks, and Integrations interactive flows.

import { constants as fsConstants } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import {
  MAX_REDACT_DEPTH,
  REDACTED_VALUE,
  asNumber,
  asRawString,
  asStringArray,
  isPlainObject,
  isRedactedOutputKey,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  type JsonRecord,
} from "../client-core.ts";
import {
  MAX_WEBHOOK_CAPTURED_HEADERS,
  MAX_WEBHOOK_HEADER_NAME_CHARS,
  validateIntegrationHttpsUrl,
} from "../client/automation.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  buildActionApprovalPrompt,
  cleanOneLine,
  clipTextToBudget,
  formatApprovalPrompt,
  formatUntrustedCardLines,
  formatUntrustedEventPayload,
  formatUntrustedSkillFiles,
  neutralizeUntrustedMarkers,
  redactCosmosSecretObject,
  type ApprovalPromptField,
} from "../format.ts";
import {
  isInteractiveTuiMainSession,
  requestOneShotApproval,
  runGuardedTuiOnlyMutation,
} from "../guards.ts";
import {
  reconcileDeletion,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosClientLike,
} from "../tools-shared.ts";
import {
  COSMOS_EVENT_SOURCE_TYPE_CODE,
  CREATABLE_COSMOS_WEBHOOK_TYPES,
  isRecord,
  type CosmosCloudEvent,
  type CosmosEventSource,
  type CosmosEventSourcePatch,
  type CosmosEventSourceType,
  type CosmosIntegration,
  type CosmosIntegrationAction,
  type CosmosSkill,
  type CosmosSkillDetail,
  type CosmosSkillImportCandidate,
  type CosmosSlackChannel,
  type CosmosWebhook,
  type CosmosWebhookSetupInstructions,
  type CosmosWorkflow,
  type CreatableCosmosWebhookType,
  type DeleteWebhooksResult,
  type DeleteWorkflowsResult,
  type InvokeIntegrationActionResult,
} from "../types.ts";
import {
  MAX_DESCRIPTION_CHARS,
  MAX_LABEL_CHARS,
  getSafeFsErrorCode,
  hasEphemeralSecretDisplay,
  pickFromList,
  requestMaskedSecretInput,
  resolveUiSpaceId,
  runLinkInspection,
  showDetailCard,
  showEphemeralSecretOnce,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
} from "../ui-core.ts";
import {
  promptTextContent,
  type CosmosUiFlowDeps,
} from "./env-net.ts";

const DEFAULT_SKILL_FILENAME = "SKILL.md";
const EVENT_SOURCE_TYPES = Object.keys(COSMOS_EVENT_SOURCE_TYPE_CODE) as Array<
  Exclude<CosmosEventSourceType, "unknown">
>;

function latestVersionFrom(detail: CosmosSkillDetail): CosmosSkillDetail["versions"][number] | undefined {
  let latest: CosmosSkillDetail["versions"][number] | undefined;
  for (const v of detail.versions) {
    if (!latest || v.number > latest.number) latest = v;
  }
  return latest;
}

function formatSkillDetailLines(detail: CosmosSkillDetail): string[] {
  const { skill, current, versions } = detail;
  const activeVersion = current ?? latestVersionFrom(detail);
  const spaces = skill.spaceIds.length > 0
    ? skill.spaceIds.map((id) => cleanOneLine(id)).join(", ")
    : "none";
  const lines = [
    `Link: cosmos:skill/${cleanOneLine(skill.skillId)}`,
    `ID: ${cleanOneLine(skill.skillId)}`,
    `Slug: ${cleanOneLine(skill.slug, "-")}`,
    `Visibility: ${cleanOneLine(skill.visibility, "unknown")}`,
    `Source: ${cleanOneLine(skill.source, "unknown")}`,
    `Published Version: ${skill.publishedVersion !== undefined ? String(skill.publishedVersion) : "none"}`,
    `Latest Version: ${skill.latestVersion !== undefined ? String(skill.latestVersion) : "none"}`,
    `Pending Reviews: ${String(skill.pendingReviewCount)}`,
    `Can Edit: ${skill.canEdit ? "yes" : "no"}`,
    `Manual Only: ${skill.manualOnly ? "yes" : "no"}`,
    `Spaces: ${spaces}`,
  ];
  if (skill.upstream) lines.push(`Upstream: ${cleanOneLine(skill.upstream, "", 160)}`);
  if (skill.effectiveRole) lines.push(`Role: ${cleanOneLine(skill.effectiveRole, "", 40)}`);
  if (skill.resourceVersion !== undefined) lines.push(`Resource Version: ${String(skill.resourceVersion)}`);
  if (skill.updatedAt) lines.push(`Updated: ${cleanOneLine(skill.updatedAt, "", 40)}`);
  if (skill.description.trim().length > 0) {
    lines.push(`Description: ${cleanOneLine(skill.description, "", MAX_DESCRIPTION_CHARS)}`);
  }
  if (activeVersion && activeVersion.checks.length > 0) {
    lines.push("", "Checks:");
    for (const check of activeVersion.checks) {
      const msg = check.message ? ` — ${cleanOneLine(check.message, "", 160)}` : "";
      lines.push(`  [${cleanOneLine(check.status, "unknown", 24)}] ${cleanOneLine(check.name, "check", 60)}${msg}`);
    }
  }
  if (versions.length > 0) {
    lines.push("", `Versions (${versions.length}):`);
    for (const v of versions.slice(0, 10)) {
      const note = v.changeNote ? ` — ${cleanOneLine(v.changeNote, "", 100)}` : "";
      lines.push(`  v${v.number} [${cleanOneLine(v.state, "unknown", 24)}] (${v.fileCount} files)${note}`);
    }
  }
  if (activeVersion && activeVersion.files.length > 0) {
    lines.push("", formatUntrustedSkillFiles(activeVersion.files));
  }
  return lines;
}

function formatEventSourceDetailLines(source: CosmosEventSource): string[] {
  const lines = [
    `Link: cosmos:trigger/${cleanOneLine(source.eventSourceId)}`,
    `ID: ${cleanOneLine(source.eventSourceId)}`,
    `Name: ${cleanOneLine(source.name, source.eventSourceId, MAX_LABEL_CHARS)}`,
    `Type: ${cleanOneLine(source.eventSourceType, "unknown", 32)}`,
    `Active: ${source.active ? "yes" : "no"}`,
  ];
  if (source.slug) lines.push(`Slug: ${cleanOneLine(source.slug, "-", 80)}`);
  if (source.resourceVersion !== undefined) lines.push(`Resource Version: ${String(source.resourceVersion)}`);
  const redactedJson = JSON.stringify(redactCosmosSecretObject(source.config, MAX_REDACT_DEPTH, isRedactedOutputKey), null, 2);
  lines.push("", "Config (redacted):", neutralizeUntrustedMarkers(redactedJson));
  return lines;
}

function parseJsonObjectInput(raw: string, fieldLabel: string): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { ok: true, value: {} };
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!isRecord(parsed) || Array.isArray(parsed)) {
      return { ok: false, error: `${fieldLabel} must be a JSON object.` };
    }
    return { ok: true, value: parsed };
  } catch (err) {
    return { ok: false, error: `Invalid ${fieldLabel} JSON: ${sanitizeCosmosErrorMessage(err)}` };
  }
}


async function promptSkillScope(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<{ allSpaces: true } | { allSpaces: false; spaceIds: string[] } | undefined> {
  const scopeChoice = await pickFromList(
    ctx,
    "Skill Target Scope",
    [
      { label: "Specific Space(s)", description: "Share only with the Space IDs you enter", value: "spaces" as const },
      { label: "ALL SPACES", description: "ALL SPACES (all spaces in tenant)", value: "all" as const },
    ],
    { noun: "scope options", signal: opSignal },
  );
  if (!scopeChoice || opSignal.aborted) return undefined;
  if (scopeChoice === "all") return { allSpaces: true };
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Entering Space IDs requires interactive input support.", "warning");
    return undefined;
  }
  const raw = await ctx.ui.input("Space IDs (comma-separated)", "space-id-1, space-id-2", { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return undefined;
  const ids = raw.split(",").map((part) => part.trim()).filter((part) => part.length > 0);
  if (ids.length === 0) {
    ctx.ui?.notify?.("At least one Space ID is required when not targeting ALL SPACES.", "warning");
    return undefined;
  }
  const validated = ids.map((id, idx) => validateRequiredId(id, `spaceIds[${idx}]`));
  return { allSpaces: false, spaceIds: validated };
}

function formatCandidateAuditBadge(cand: CosmosSkillImportCandidate): string {
  const parts: string[] = [];
  if (cand.existingSkillId) {
    parts.push(`already in library (${cleanOneLine(cand.existingSkillId, "", 40)})`);
  }
  const flagged = cand.audits.filter((a) => a.status === "warn" || a.status === "fail");
  if (flagged.length > 0) {
    const summary = flagged
      .map((a) => {
        const msg = a.message ? `: ${cleanOneLine(a.message, "", 60)}` : "";
        return `[${cleanOneLine(a.status, "warn", 12)}] ${cleanOneLine(a.name, "audit", 32)}${msg}`;
      })
      .join(", ");
    parts.push(`audits: ${summary}`);
  }
  if (flagged.length === 0 && cand.audits.length > 0) {
    parts.push(`audits: ${cand.audits.length} pass`);
  }
  return parts.length > 0 ? ` · ${parts.join(" · ")}` : "";
}

async function pickImportCandidatePaths(
  ctx: CosmosCommandContextLike,
  candidates: readonly CosmosSkillImportCandidate[],
  opSignal: AbortSignal,
  commitSha?: string,
): Promise<string[] | undefined> {
  if (candidates.length === 0) return undefined;
  const shaSuffix = commitSha ? ` (${cleanOneLine(commitSha, "", 12)})` : "";
  if (candidates.length === 1) {
    const only = candidates[0];
    if (!only) return undefined;
    const picked = await pickFromList(
      ctx,
      `Select Skill to Import${shaSuffix}`,
      [
        {
          label: `${cleanOneLine(only.name || only.path, only.path, 50)} (${only.fileCount} files)`,
          description: `${cleanOneLine(only.path, "", 80)}${only.description ? ` · ${cleanOneLine(only.description, "", 60)}` : ""}${formatCandidateAuditBadge(only)}`,
          value: only.path,
        },
      ],
      { noun: "candidates", signal: opSignal },
    );
    return picked ? [picked] : undefined;
  }

  const selected = new Set<string>();
  for (;;) {
    const items: Array<CosmosListItem<string>> = [
      ...(selected.size > 0
        ? [{ label: `Done (${selected.size} selected)`, description: "Proceed to scope selection", value: "__done__" }]
        : []),
      { label: `Select all (${candidates.length})`, description: "Import every discovered skill", value: "__all__" },
      ...candidates.map((cand) => ({
        label: `${selected.has(cand.path) ? "[x]" : "[ ]"} ${cleanOneLine(cand.name || cand.path, cand.path, 50)}`,
        description: `${cleanOneLine(cand.path, "", 80)} · ${cand.fileCount} files${cand.description ? ` · ${cleanOneLine(cand.description, "", 50)}` : ""}${formatCandidateAuditBadge(cand)}`,
        searchText: `${cand.path} ${cand.name} ${cand.description}`,
        value: cand.path,
      })),
    ];
    const choice = await pickFromList(ctx, `Select Skill Paths to Import${shaSuffix}`, items, {
      noun: "candidates",
      signal: opSignal,
    });
    if (!choice || opSignal.aborted) return undefined;
    if (choice === "__all__") return candidates.map((cand) => cand.path);
    if (choice === "__done__") return Array.from(selected);
    if (selected.has(choice)) {
      selected.delete(choice);
      continue;
    }
    selected.add(choice);
  }
}

// Strictly read-only: displays Cloud Skill metadata, checks, versions, and untrusted file previews.
export async function inspectCosmosSkill(
  skillId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal?: AbortSignal,
): Promise<void> {
  try {
    const validSkillId = validateRequiredId(skillId, "skillId");
    const settings = deps.loadSettings(ctx);
    const client = await deps.getClient(ctx, settings);
    if (typeof client.getSkill !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting skills.", "warning");
      return;
    }
    const detail = await client.getSkill(validSkillId, opSignal);
    if (opSignal?.aborted) return;
    await showDetailCard(ctx, {
      title: `Skill: ${cleanOneLine(detail.skill.slug || detail.skill.skillId, detail.skill.skillId, 50)}`,
      lines: formatSkillDetailLines(detail),
      backLabel: "Close",
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal?.aborted) return;
    ctx.ui?.notify?.(
      `Could not inspect Cosmos skill ${cleanOneLine(skillId, "unknown", 60)}: ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
  }
}

// Strictly read-only: displays redacted Cloud Event Source configuration with zero mutating actions.
export async function inspectCosmosEventSource(
  eventSourceId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal?: AbortSignal,
): Promise<void> {
  try {
    const validId = validateRequiredId(eventSourceId, "eventSourceId");
    const settings = deps.loadSettings(ctx);
    const client = await deps.getClient(ctx, settings);
    if (typeof client.getEventSource !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting event sources.", "warning");
      return;
    }
    const source = await client.getEventSource(validId, opSignal);
    if (opSignal?.aborted) return;
    await showDetailCard(ctx, {
      title: `Trigger: ${cleanOneLine(source.name || source.eventSourceId, source.eventSourceId, 50)}`,
      lines: formatEventSourceDetailLines(source),
      backLabel: "Close",
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal?.aborted) return;
    ctx.ui?.notify?.(
      `Could not inspect Cosmos trigger ${cleanOneLine(eventSourceId, "unknown", 60)}: ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
  }
}

const RFC_HEADER_NAME_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const MAX_INSPECT_FILTER_KEYS = 20;

function formatInspectHeaderNames(headers: readonly string[]): string {
  if (headers.length === 0) return "none";
  const valid: string[] = [];
  let omitted = 0;
  for (const raw of headers) {
    if (raw.length > 0 && raw.length <= MAX_WEBHOOK_HEADER_NAME_CHARS && RFC_HEADER_NAME_TOKEN_RE.test(raw)) {
      valid.push(raw);
    } else {
      omitted += 1;
    }
  }
  const shown = valid.slice(0, MAX_WEBHOOK_CAPTURED_HEADERS);
  const extraValid = valid.length - shown.length;
  const parts: string[] = [];
  if (shown.length > 0) parts.push(shown.join(", "));
  if (extraValid > 0) parts.push(`+${extraValid} more`);
  if (omitted > 0) parts.push(`${omitted} invalid header name(s) omitted`);
  return parts.length > 0 ? parts.join(" · ") : "none";
}

type WorkflowBaseDisplay = Pick<
  CosmosWorkflow,
  | "workflowId"
  | "slug"
  | "name"
  | "enabled"
  | "eventSourceId"
  | "expertId"
  | "resourceVersion"
  | "actorUserId"
  | "perMinuteCreateAgentLimit"
  | "overrideAutoCleanupOnIdle"
>;

function formatWorkflowBaseLines(workflow: WorkflowBaseDisplay): string[] {
  return [
    `Workflow ID: ${cleanOneLine(workflow.workflowId, "")}`,
    `Slug: ${cleanOneLine(workflow.slug, "-")}`,
    `Name: ${cleanOneLine(workflow.name, workflow.workflowId, MAX_LABEL_CHARS)}`,
    `Enabled: ${workflow.enabled ? "yes" : "no"}`,
    `Event Source ID: ${cleanOneLine(workflow.eventSourceId, "-")}`,
    `Expert ID: ${cleanOneLine(workflow.expertId, "-")}`,
    `Resource Version: ${workflow.resourceVersion !== undefined ? String(workflow.resourceVersion) : "unknown"}`,
    `Actor User ID: ${cleanOneLine(workflow.actorUserId, "-")}`,
    `Rate Limit: ${workflow.perMinuteCreateAgentLimit ? `${workflow.perMinuteCreateAgentLimit}/min` : "default"}`,
    `Override Auto-Cleanup: ${workflow.overrideAutoCleanupOnIdle !== undefined ? (workflow.overrideAutoCleanupOnIdle ? "yes" : "no") : "default"}`,
  ];
}

function formatWorkflowInspectLines(workflow: JsonRecord): string[] {
  const workflowId = asRawString(workflow.workflowId) ?? "";
  const lines = formatWorkflowBaseLines({
    workflowId,
    slug: asRawString(workflow.slug) ?? "",
    name: asRawString(workflow.name) ?? "",
    enabled: workflow.enabled === true,
    eventSourceId: asRawString(workflow.eventSourceId) ?? "",
    expertId: asRawString(workflow.expertId) ?? "",
    resourceVersion: asNumber(workflow.resourceVersion),
    actorUserId: asRawString(workflow.actorUserId) ?? "",
    perMinuteCreateAgentLimit: asNumber(workflow.perMinuteCreateAgentLimit),
    overrideAutoCleanupOnIdle:
      typeof workflow.overrideAutoCleanupOnIdle === "boolean" ? workflow.overrideAutoCleanupOnIdle : undefined,
  });
  const createdAt = asRawString(workflow.createdAt);
  const updatedAt = asRawString(workflow.updatedAt);
  if (createdAt) lines.push(`Created At: ${cleanOneLine(createdAt, "", 48)}`);
  if (updatedAt) lines.push(`Updated At: ${cleanOneLine(updatedAt, "", 48)}`);
  const filterKeys = isPlainObject(workflow.eventFilter) ? Object.keys(workflow.eventFilter) : [];
  if (filterKeys.length > 0) {
    const shownKeys = filterKeys.slice(0, MAX_INSPECT_FILTER_KEYS).map((k) => cleanOneLine(k, "(key)", 64));
    const suffix = filterKeys.length > MAX_INSPECT_FILTER_KEYS ? ` … (+${filterKeys.length - MAX_INSPECT_FILTER_KEYS} more)` : "";
    lines.push(`Event Filter Keys (${filterKeys.length}): ${shownKeys.join(", ")}${suffix} (values omitted)`);
  } else {
    lines.push("Event Filter Keys: none");
  }
  const initialInstructions = asRawString(workflow.initialInstructions);
  lines.push(
    initialInstructions && initialInstructions.length > 0
      ? `Initial Instructions: present (${initialInstructions.length} chars; content omitted)`
      : "Initial Instructions: none",
  );
  const description = asRawString(workflow.description);
  lines.push(
    description && description.length > 0
      ? `Description: ${cleanOneLine(description, "", MAX_DESCRIPTION_CHARS)}`
      : "Description: none",
  );
  return lines;
}

// Inspector-only summary: omits webhook URL (may carry query secrets) and accepts only RFC header-name tokens.
function formatWebhookInspectLines(webhook: JsonRecord): string[] {
  const lines = [
    `Webhook ID: ${cleanOneLine(asRawString(webhook.webhookId) ?? "", "")}`,
    `Type: ${cleanOneLine(asRawString(webhook.type) ?? "", "unknown", 48)}`,
    `Active: ${webhook.active === true ? "yes" : "no"}`,
  ];
  const userId = asRawString(webhook.userId);
  const tenantId = asRawString(webhook.tenantId);
  const createdAt = asRawString(webhook.createdAt);
  if (userId) lines.push(`User ID: ${cleanOneLine(userId, "")}`);
  if (tenantId) lines.push(`Tenant ID: ${cleanOneLine(tenantId, "")}`);
  if (createdAt) lines.push(`Created At: ${cleanOneLine(createdAt, "", 48)}`);
  lines.push(`Captured Headers: ${formatInspectHeaderNames(asStringArray(webhook.capturedHeaders))}`);
  const description = asRawString(webhook.description);
  lines.push(
    description && description.length > 0
      ? `Description: ${cleanOneLine(description, "", MAX_DESCRIPTION_CHARS)}`
      : "Description: none",
  );
  return lines;
}

// Strictly read-only: displays Cloud Workflow metadata summary without raw prompt/filter values or mutations.
export function inspectCosmosWorkflow(
  workflowId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos workflow", async (client) => {
    const validId = validateRequiredId(workflowId, "workflowId");
    if (typeof client.getWorkflow !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting workflows.", "warning");
      return undefined;
    }
    const rawWorkflow = await client.getWorkflow(validId, opSignal);
    if (opSignal.aborted) return undefined;
    const redactedWorkflow = redactSecretLeaves(rawWorkflow);
    const workflow = isPlainObject(redactedWorkflow) ? redactedWorkflow : {};
    const workflowIdValue = asRawString(workflow.workflowId) ?? validId;
    const workflowName = asRawString(workflow.name) ?? "";
    return {
      title: `Workflow: ${cleanOneLine(workflowName || workflowIdValue, workflowIdValue, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_WORKFLOW_LABEL, formatWorkflowInspectLines(workflow)),
    };
  });
}

// Strictly read-only: displays allowlisted Cloud Webhook metadata; never exposes secrets, URL, or header values.
export function inspectCosmosWebhook(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos webhook", async (client) => {
    const validId = validateRequiredId(webhookId, "webhookId");
    if (typeof client.getWebhook !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting webhooks.", "warning");
      return undefined;
    }
    const rawWebhook = await client.getWebhook(validId, opSignal);
    if (opSignal.aborted) return undefined;
    const redactedWebhook = redactSecretLeaves(rawWebhook);
    const webhook = isPlainObject(redactedWebhook) ? redactedWebhook : {};
    const webhookIdValue = asRawString(webhook.webhookId) ?? validId;
    return {
      title: `Webhook: ${cleanOneLine(webhookIdValue, validId, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_WEBHOOK_LABEL, formatWebhookInspectLines(webhook)),
    };
  });
}

// Edits selected Expert fields with optimistic concurrency and one-shot approval (no confirm fallback).

async function runCreateSkillFlow(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Skill requires an interactive TUI main session.", "warning");
    return;
  }
  if (typeof client.createSkill !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating skills.", "error");
    return;
  }
  const rawFilename = typeof ctx.ui?.input === "function"
    ? await ctx.ui.input(`Skill filename (default: ${DEFAULT_SKILL_FILENAME})`, DEFAULT_SKILL_FILENAME, { signal: opSignal })
    : DEFAULT_SKILL_FILENAME;
  if (rawFilename === undefined || opSignal.aborted) return;
  const filename = rawFilename.trim().length > 0
    ? validateSingleLineInput(rawFilename, "filename", { required: true })
    : DEFAULT_SKILL_FILENAME;
  if (!filename) return;

  const content = await promptTextContent(ctx, `Content for ${filename}`, "", opSignal);
  if (content === undefined || opSignal.aborted) return;

  const rawNote = typeof ctx.ui?.input === "function"
    ? await ctx.ui.input("Change note (optional)", "Initial version", { signal: opSignal })
    : "";
  if (rawNote === undefined || opSignal.aborted) return;
  const changeNote = rawNote.trim().length > 0 ? rawNote.trim() : undefined;

  const scope = await promptSkillScope(ctx, opSignal);
  if (!scope || opSignal.aborted) return;

  const prompt = formatApprovalPrompt({
    action: "create_skill",
    paths: [filename],
    ...(changeNote ? { changeNote } : {}),
    ...(scope.allSpaces ? { allSpaces: true } : { spaceIds: scope.spaceIds }),
  });
  const approval = await requestOneShotApproval(ctx, prompt, opSignal);
  if (!approval.approved) {
    ctx.ui?.notify?.(approval.reason, "info");
    return;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Skill requires an interactive TUI main session.", "warning");
    return;
  }
  if (opSignal.aborted) return;

  const result = await client.createSkill({
    files: [{ path: filename, content }],
    ...(changeNote ? { changeNote } : {}),
    ...(scope.allSpaces ? { allSpaces: true } : { spaceIds: scope.spaceIds }),
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  ctx.ui?.notify?.(
    `Created skill ${cleanOneLine(result.skill.slug || result.skill.skillId, result.skill.skillId, 50)} (cosmos:skill/${cleanOneLine(result.skill.skillId)}).`,
    "info",
  );
}

async function runImportSkillsFlow(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Importing Cloud Skills requires an interactive TUI main session.", "warning");
    return;
  }
  if (typeof client.previewSkillImport !== "function" || typeof client.importSkills !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support importing skills.", "error");
    return;
  }
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Importing skills requires interactive input support.", "warning");
    return;
  }
  const rawSource = await ctx.ui.input("Repository source to import skills from", "owner/repo or URL", { signal: opSignal });
  if (rawSource === undefined || opSignal.aborted) return;
  const source = validateSingleLineInput(rawSource, "source", { required: true });
  if (!source) return;

  const preview = await client.previewSkillImport(source, opSignal);
  if (opSignal.aborted) return;
  if (preview.candidates.length === 0) {
    ctx.ui?.notify?.(`No importable skills found in ${cleanOneLine(source, "", 80)}.`, "info");
    return;
  }

  const paths = await pickImportCandidatePaths(ctx, preview.candidates, opSignal, preview.commitSha);
  if (!paths || paths.length === 0 || opSignal.aborted) return;

  const scope = await promptSkillScope(ctx, opSignal);
  if (!scope || opSignal.aborted) return;

  const selectedCandidates = preview.candidates.filter((cand) => paths.includes(cand.path));
  const importWarnings: string[] = [];
  for (const cand of selectedCandidates) {
    if (cand.existingSkillId) {
      importWarnings.push(
        `${cleanOneLine(cand.path, "", 80)}: already in library (${cleanOneLine(cand.existingSkillId, "", 40)})`,
      );
    }
    for (const audit of cand.audits) {
      const msg = audit.message ? `: ${cleanOneLine(audit.message, "", 120)}` : "";
      importWarnings.push(
        `${cleanOneLine(cand.path, "", 80)} [${cleanOneLine(audit.status, "unknown", 16)}] ${cleanOneLine(audit.name, "audit", 40)}${msg}`,
      );
    }
  }

  const prompt = formatApprovalPrompt({
    action: "import_skills",
    source,
    ...(preview.commitSha ? { commitSha: preview.commitSha } : {}),
    paths,
    ...(importWarnings.length > 0 ? { importWarnings } : {}),
    ...(scope.allSpaces ? { allSpaces: true } : { spaceIds: scope.spaceIds }),
  });
  const approval = await requestOneShotApproval(ctx, prompt, opSignal);
  if (!approval.approved) {
    ctx.ui?.notify?.(approval.reason, "info");
    return;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Importing Cloud Skills requires an interactive TUI main session.", "warning");
    return;
  }
  if (opSignal.aborted) return;

  const result = await client.importSkills({
    source,
    paths,
    ...(scope.allSpaces ? { allSpaces: true } : { spaceIds: scope.spaceIds }),
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  const errorNote = result.errors.length > 0
    ? ` (${result.errors.length} error(s): ${cleanOneLine(result.errors.join("; "), "", 160)})`
    : "";
  ctx.ui?.notify?.(
    `Imported ${result.skills.length} skill(s) from ${cleanOneLine(source, "", 60)}${errorNote}.`,
    result.errors.length > 0 ? "warning" : "info",
  );
}

async function runProposeSkillVersionFlow(
  client: CosmosClientLike,
  detail: CosmosSkillDetail,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Proposing a skill version requires an interactive TUI main session.", "warning");
    return;
  }
  if (typeof client.proposeSkillVersion !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support proposing skill versions.", "error");
    return;
  }
  const baseVersion = detail.current ?? latestVersionFrom(detail);
  if (!baseVersion) {
    ctx.ui?.notify?.("Cannot propose a new skill version: no base version snapshot is available.", "error");
    return;
  }
  if (baseVersion.files.length !== baseVersion.fileCount) {
    ctx.ui?.notify?.(
      `Cannot propose a new skill version: base snapshot is incomplete (${baseVersion.files.length} of ${baseVersion.fileCount} files loaded).`,
      "error",
    );
    return;
  }
  const rawFilename = typeof ctx.ui?.input === "function"
    ? await ctx.ui.input(`Skill filename (default: ${DEFAULT_SKILL_FILENAME})`, DEFAULT_SKILL_FILENAME, { signal: opSignal })
    : DEFAULT_SKILL_FILENAME;
  if (rawFilename === undefined || opSignal.aborted) return;
  const filename = rawFilename.trim().length > 0
    ? validateSingleLineInput(rawFilename, "filename", { required: true })
    : DEFAULT_SKILL_FILENAME;
  if (!filename) return;

  const existingFile = baseVersion.files.find((f) => f.path === filename);
  const content = await promptTextContent(ctx, `New content for ${filename}`, existingFile?.content ?? "", opSignal);
  if (content === undefined || opSignal.aborted) return;

  const rawNote = typeof ctx.ui?.input === "function"
    ? await ctx.ui.input("Change note (optional)", "Describe your update", { signal: opSignal })
    : "";
  if (rawNote === undefined || opSignal.aborted) return;
  const changeNote = rawNote.trim().length > 0 ? rawNote.trim() : undefined;

  const mergedFiles = baseVersion.files.some((f) => f.path === filename)
    ? baseVersion.files.map((f) => (f.path === filename ? { path: filename, content } : { path: f.path, content: f.content }))
    : [...baseVersion.files.map((f) => ({ path: f.path, content: f.content })), { path: filename, content }];
  const promptPaths = mergedFiles.map((f) => (f.path === filename ? `[edited] ${f.path}` : f.path));

  const prompt = formatApprovalPrompt({
    action: "propose_skill_version",
    skillId: detail.skill.skillId,
    ...(detail.skill.slug ? { skillSlug: detail.skill.slug } : {}),
    paths: promptPaths,
    ...(changeNote ? { changeNote } : {}),
    ...(detail.skill.resourceVersion !== undefined ? { expectedResourceVersion: detail.skill.resourceVersion } : {}),
  });
  const approval = await requestOneShotApproval(ctx, prompt, opSignal);
  if (!approval.approved) {
    ctx.ui?.notify?.(approval.reason, "info");
    return;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Proposing a skill version requires an interactive TUI main session.", "warning");
    return;
  }
  if (opSignal.aborted) return;

  const result = await client.proposeSkillVersion({
    skillId: detail.skill.skillId,
    files: mergedFiles,
    ...(changeNote ? { changeNote } : {}),
    ...(detail.skill.resourceVersion !== undefined ? { expectedResourceVersion: detail.skill.resourceVersion } : {}),
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  const verText = result.version ? ` v${result.version.number}` : "";
  ctx.ui?.notify?.(
    `Proposed new version${verText} for skill ${cleanOneLine(detail.skill.slug || detail.skill.skillId, detail.skill.skillId, 50)}.`,
    "info",
  );
}

// Browses Cloud Skills with create, repo import, and version proposal flows.
export async function browseSkills(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  query?: string,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listSkills !== "function" || typeof client.getSkill !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Cloud Skills.", "error");
    return;
  }
  const res = await client.listSkills({
    ...(query ? { query } : {}),
    ...(spaceId ? { spaceId } : {}),
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Skills are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<CosmosListItem<{ kind: "create" } | { kind: "import" } | { kind: "skill"; skill: CosmosSkill }>> = [
    ...(canMutate ? [
      { label: "Create skill", description: "Author a new Cloud Skill (one-shot approval)", value: { kind: "create" as const } },
      { label: "Import from repo", description: "Preview and import skills from a repository", value: { kind: "import" as const } },
    ] : []),
    ...res.skills.map((skill) => ({
      label: `${cleanOneLine(skill.slug || skill.skillId, skill.skillId, 50)} [${skill.visibility}]`,
      description: `${skill.source} · v${skill.publishedVersion ?? skill.latestVersion ?? "?"}${skill.description ? ` · ${cleanOneLine(skill.description, "", 80)}` : ""}`,
      searchText: `${skill.skillId} ${skill.slug} ${skill.description} ${skill.source}`,
      value: { kind: "skill" as const, skill },
    })),
  ];
  const picked = await pickFromList(ctx, "Cosmos Cloud Skills", items, {
    noun: "skills",
    signal: opSignal,
  });
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "create") {
    await runCreateSkillFlow(client, ctx, opSignal);
    return;
  }
  if (picked.kind === "import") {
    await runImportSkillsFlow(client, ctx, opSignal);
    return;
  }

  const detail = await client.getSkill(picked.skill.skillId, opSignal);
  if (opSignal.aborted) return;
  const action = await showDetailCard(ctx, {
    title: `Skill: ${cleanOneLine(detail.skill.slug || detail.skill.skillId, detail.skill.skillId, 50)}`,
    lines: formatSkillDetailLines(detail),
    ...(canMutate ? { acceptLabel: "Propose new version" } : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || !canMutate || action !== "accept") return;
  await runProposeSkillVersionFlow(client, detail, ctx, opSignal);
}

async function runCreateEventSourceFlow(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Trigger requires an interactive TUI main session.", "warning");
    return;
  }
  if (typeof client.createEventSource !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating event sources.", "error");
    return;
  }
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Creating an event source requires interactive input support.", "warning");
    return;
  }
  const rawName = await ctx.ui.input("Event source name", "My trigger", { signal: opSignal });
  if (rawName === undefined || opSignal.aborted) return;
  const name = validateSingleLineInput(rawName, "name", { required: true, displayName: true });
  if (!name) return;

  const eventSourceType = await pickFromList(
    ctx,
    "Event Source Type",
    EVENT_SOURCE_TYPES.map((typeKey) => ({ label: typeKey, value: typeKey })),
    { noun: "event source types", signal: opSignal },
  );
  if (!eventSourceType || opSignal.aborted) return;

  const rawSlug = await ctx.ui.input("Slug (optional — leave blank for default)", "", { signal: opSignal });
  if (rawSlug === undefined || opSignal.aborted) return;
  const desiredSlug = rawSlug.trim().length > 0
    ? validateSingleLineInput(rawSlug, "slug", { required: true })
    : undefined;

  const rawConfig = await promptTextContent(ctx, "Event source config JSON (optional — blank for {})", "{}", opSignal);
  if (rawConfig === undefined || opSignal.aborted) return;
  const parsedConfig = parseJsonObjectInput(rawConfig, "config");
  if (!parsedConfig.ok) {
    ctx.ui?.notify?.(parsedConfig.error, "warning");
    return;
  }

  const prompt = formatApprovalPrompt({
    action: "create_event_source",
    eventSourceName: name,
    eventSourceType,
    ...(desiredSlug ? { slug: desiredSlug } : {}),
  });
  const approval = await requestOneShotApproval(ctx, prompt, opSignal);
  if (!approval.approved) {
    ctx.ui?.notify?.(approval.reason, "info");
    return;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Trigger requires an interactive TUI main session.", "warning");
    return;
  }
  if (opSignal.aborted) return;

  const created = await client.createEventSource({
    name,
    eventSourceType,
    ...(desiredSlug ? { desiredSlug } : {}),
    config: parsedConfig.value,
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  ctx.ui?.notify?.(
    `Created event source ${cleanOneLine(created.name, created.eventSourceId, 50)} (cosmos:trigger/${cleanOneLine(created.eventSourceId)}).`,
    "info",
  );
}

async function runPatchEventSourceFlow(
  client: CosmosClientLike,
  detail: CosmosEventSource,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  toggleOnly: boolean,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Updating a Cloud Trigger requires an interactive TUI main session.", "warning");
    return;
  }
  if (detail.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot update this event source because resourceVersion is missing.", "warning");
    return;
  }
  if (typeof client.patchEventSource !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating event sources.", "error");
    return;
  }

  let nextName: string | undefined;
  let nextActive: boolean | undefined;
  let configPatch: Record<string, unknown> | undefined;

  if (toggleOnly) {
    nextActive = !detail.active;
  }
  if (!toggleOnly) {
    const rawName = typeof ctx.ui?.input === "function"
      ? await ctx.ui.input(
        `New name (blank keeps "${cleanOneLine(detail.name, detail.eventSourceId, 40)}")`,
        "",
        { signal: opSignal },
      )
      : "";
    if (rawName === undefined || opSignal.aborted) return;
    if (rawName.trim().length > 0) {
      const candidate = validateSingleLineInput(rawName, "name", { required: true, displayName: true });
      if (candidate && candidate !== detail.name) nextName = candidate;
    }

    const activeChoice = await pickFromList(
      ctx,
      "Active state",
      [
        { label: `Keep current (${detail.active ? "active" : "inactive"})`, value: "keep" as const },
        { label: "Enable (active)", value: "on" as const },
        { label: "Disable (inactive)", value: "off" as const },
      ],
      { noun: "states", signal: opSignal },
    );
    if (!activeChoice || opSignal.aborted) return;
    if (activeChoice === "on" && !detail.active) nextActive = true;
    if (activeChoice === "off" && detail.active) nextActive = false;

    const rawPatch = await promptTextContent(
      ctx,
      "Config JSON patch (optional — blank preserves existing config/secrets)",
      "",
      opSignal,
    );
    if (rawPatch === undefined || opSignal.aborted) return;
    if (rawPatch.trim().length > 0) {
      const parsed = parseJsonObjectInput(rawPatch, "configPatch");
      if (!parsed.ok) {
        ctx.ui?.notify?.(parsed.error, "warning");
        return;
      }
      if (Object.keys(parsed.value).length > 0) {
        configPatch = parsed.value;
      }
    }
  }

  const changedFields: string[] = [];
  if (nextName !== undefined) changedFields.push("name");
  if (nextActive !== undefined) changedFields.push("active");
  if (configPatch !== undefined) changedFields.push("config");
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No trigger changes to apply.", "info");
    return;
  }

  const patch: CosmosEventSourcePatch = {
    eventSourceId: detail.eventSourceId,
    expectedResourceVersion: detail.resourceVersion,
    ...(nextName !== undefined ? { name: nextName } : {}),
    ...(nextActive !== undefined ? { active: nextActive } : {}),
    ...(configPatch !== undefined ? { configPatch } : {}),
    signal: opSignal,
  };
  const prompt = formatApprovalPrompt({
    action: "update_event_source",
    eventSourceId: detail.eventSourceId,
    eventSourceName: nextName ?? detail.name,
    ...(nextActive !== undefined ? { active: nextActive } : {}),
    changedFields,
    expectedResourceVersion: detail.resourceVersion,
  });
  const approval = await requestOneShotApproval(ctx, prompt, opSignal);
  if (!approval.approved) {
    ctx.ui?.notify?.(approval.reason, "info");
    return;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Updating a Cloud Trigger requires an interactive TUI main session.", "warning");
    return;
  }
  if (opSignal.aborted) return;

  const updated = await client.patchEventSource(patch);
  if (opSignal.aborted) return;
  ctx.ui?.notify?.(
    `Updated event source ${cleanOneLine(updated.name, updated.eventSourceId, 50)} [${updated.active ? "active" : "inactive"}] (v${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}).`,
    "info",
  );
}

async function runDeleteEventSourceFlow(
  client: CosmosClientLike,
  detail: CosmosEventSource,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a Cloud Trigger requires an interactive TUI main session.", "warning");
    return;
  }
  const deleteEventSources = client.deleteEventSources;
  if (typeof deleteEventSources !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting event sources.", "error");
    return;
  }
  const outcome = await runGuardedTuiOnlyMutation({
    action: "delete_event_source",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => formatApprovalPrompt({
      action: "delete_event_source",
      eventSourceIds: [detail.eventSourceId],
      eventSourceName: detail.name,
    }),
    execute: () => deleteEventSources.call(client, [detail.eventSourceId], opSignal),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return;
  }
  if (opSignal.aborted) return;
  const res = outcome.value;
  const status = res.success
    ? reconcileDeletion(detail.eventSourceId, res.deletedIds, res.failedIds)
    : "failed";
  const label = `${cleanOneLine(detail.name, detail.eventSourceId, 50)} (${cleanOneLine(detail.eventSourceId)})`;
  if (status === "confirmed") {
    ctx.ui?.notify?.(`Deleted event source ${label}.`, "info");
  } else if (status === "failed") {
    ctx.ui?.notify?.(`Failed to delete event source ${label}.`, "error");
  } else {
    ctx.ui?.notify?.(
      `Deletion of event source ${label} was not confirmed by Cosmos.`,
      "warning",
    );
  }
}

// Browses Cloud Triggers (Event Sources) with create, toggle/edit, and destructive delete flows.
export async function browseTriggers(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listEventSources !== "function" || typeof client.getEventSource !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Cloud Triggers.", "error");
    return;
  }
  const res = await client.listEventSources(opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Triggers are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<CosmosListItem<{ kind: "create" } | { kind: "source"; source: CosmosEventSource }>> = [
    ...(canMutate
      ? [{ label: "Create event source", description: "Create a new Cloud Trigger (one-shot approval)", value: { kind: "create" as const } }]
      : []),
    ...res.eventSources.map((source) => ({
      label: `${cleanOneLine(source.name || source.eventSourceId, source.eventSourceId, 50)} [${source.active ? "active" : "inactive"}]`,
      description: `${cleanOneLine(source.eventSourceType, "unknown", 24)} · id:${cleanOneLine(source.eventSourceId)}`,
      searchText: `${source.eventSourceId} ${source.name} ${source.eventSourceType} ${source.slug ?? ""}`,
      value: { kind: "source" as const, source },
    })),
  ];
  const picked = await pickFromList(ctx, "Cosmos Cloud Triggers", items, {
    noun: "triggers",
    signal: opSignal,
  });
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "create") {
    await runCreateEventSourceFlow(client, ctx, opSignal);
    return;
  }

  const detail = await client.getEventSource(picked.source.eventSourceId, opSignal);
  if (opSignal.aborted) return;
  const action = await showDetailCard(ctx, {
    title: `Trigger: ${cleanOneLine(detail.name || detail.eventSourceId, detail.eventSourceId, 50)}`,
    lines: formatEventSourceDetailLines(detail),
    ...(canMutate ? {
      acceptLabel: detail.active ? "Disable trigger" : "Enable trigger",
      extraActions: [
        { label: "Edit trigger", value: "edit" },
        { label: "Delete event source", value: "delete" },
      ],
    } : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || !canMutate || action === "back") return;
  if (action === "accept") {
    await runPatchEventSourceFlow(client, detail, ctx, opSignal, true);
    return;
  }
  if (action === "edit") {
    await runPatchEventSourceFlow(client, detail, ctx, opSignal, false);
    return;
  }
  if (action === "delete") {
    await runDeleteEventSourceFlow(client, detail, ctx, deps, opSignal);
  }
}

// Browses recent Cloud Events with sanitized, secret-redacted payload detail cards.
export async function browseEvents(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  source?: string,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listEvents !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Cloud Events.", "error");
    return;
  }
  const res = await client.listEvents({
    ...(source ? { source } : {}),
    limit: settings.defaultListLimit,
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Events are disabled or unavailable on this tenant.", "info");
    return;
  }
  const picked = await pickFromList<CosmosCloudEvent>(
    ctx,
    source ? `Cosmos Cloud Events (${cleanOneLine(source, "", 30)})` : "Cosmos Cloud Events",
    res.events.map((ev) => ({
      label: `${cleanOneLine(ev.source, "unknown", 24)}/${cleanOneLine(ev.eventType, "unknown", 40)}`,
      description: `${ev.receivedAt ? `${cleanOneLine(ev.receivedAt, "", 32)} · ` : ""}id:${cleanOneLine(ev.eventId)}`,
      searchText: `${ev.eventId} ${ev.source} ${ev.eventType} ${ev.receivedAt ?? ""}`,
      value: ev,
    })),
    { noun: "events", signal: opSignal },
  );
  if (!picked || opSignal.aborted) return;

  const lines = [
    `Event ID: ${cleanOneLine(picked.eventId)}`,
    `Source: ${cleanOneLine(picked.source, "unknown", 40)}`,
    `Event Type: ${cleanOneLine(picked.eventType, "unknown", 80)}`,
    ...(picked.receivedAt ? [`Received At: ${cleanOneLine(picked.receivedAt, "", 40)}`] : []),
    ...(picked.tenantId ? [`Tenant ID: ${cleanOneLine(picked.tenantId)}`] : []),
    ...(picked.userId ? [`User ID: ${cleanOneLine(picked.userId)}`] : []),
    "",
    formatUntrustedEventPayload(picked.payloadJson),
  ];
  await showDetailCard(ctx, {
    title: `Event: ${cleanOneLine(picked.eventType || picked.eventId, picked.eventId, 50)}`,
    lines,
    backLabel: "Close",
    signal: opSignal,
  });
}

const NO_FILTER_THRESHOLD = Number.POSITIVE_INFINITY;
const DESTRUCTIVE_HEADER = "DESTRUCTIVE — CANNOT BE UNDONE";
const MASKED_SECRET_APPROVAL_PLACEHOLDER = "[masked secret — never shown or logged]";
const SECRET_PREPARE_ABORT = new Error("WEBHOOK_SECRET_ABORT");
const MAX_WEBHOOK_SECRET_BYTES = 16 * 1024;
const MAX_SLACK_CHANNEL_PAGES = 20;
const UTF8_FATAL_DECODER = new TextDecoder("utf-8", { fatal: true });
const NO_EDITOR_WARNING = "Structured editing requires ctx.ui.editor; value left unchanged.";
const NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;

type EditorPrefillResult =
  | { kind: "unavailable" }
  | { kind: "cancelled" }
  | { kind: "unchanged" }
  | { kind: "value"; value: string };

// Opens ctx.ui.editor with a real prefill; never falls back to ctx.ui.input and treats unchanged submits as no-ops.
async function promptEditorPrefill(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
): Promise<EditorPrefillResult> {
  if (typeof ctx.ui?.editor !== "function") {
    ctx.ui?.notify?.(NO_EDITOR_WARNING, "warning");
    return { kind: "unavailable" };
  }
  const raw = await ctx.ui.editor(title, prefill, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return { kind: "cancelled" };
  if (raw === prefill || (prefill === "" && raw.trim().length === 0)) return { kind: "unchanged" };
  return { kind: "value", value: raw };
}

function parseCapturedHeadersText(raw: string): { ok: true; headers: string[] } | { ok: false; error: string } {
  const headers: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    try {
      const valid = validateSingleLineInput(trimmed, "capturedHeaders", {
        required: true,
        maxLength: MAX_WEBHOOK_HEADER_NAME_CHARS,
      });
      if (valid) headers.push(valid);
    } catch (err) {
      return { ok: false, error: sanitizeCosmosErrorMessage(err) };
    }
  }
  if (headers.length > MAX_WEBHOOK_CAPTURED_HEADERS) {
    return {
      ok: false,
      error: `Invalid capturedHeaders: at most ${MAX_WEBHOOK_CAPTURED_HEADERS} headers are allowed.`,
    };
  }
  return { ok: true, headers };
}

function parseNonNegativeIntInput(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!NON_NEGATIVE_INT_RE.test(trimmed)) return undefined;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

type SecretFileReadResult =
  | { ok: true; secret: string; byteCount: number }
  | { ok: false; reason: string };

// Strictly opens regular non-symlink files without blocking, caps size at 16 KiB, strips one trailing newline, and closes fd.
async function readSecretFromFile(filePath: string): Promise<SecretFileReadResult> {
  if (filePath.length === 0 || filePath.includes("\0")) {
    return { ok: false, reason: "Invalid secret file path: must be non-empty without NUL bytes." };
  }
  const flags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK;
  let handle: FileHandle | undefined;
  let buf: Buffer | undefined;
  try {
    handle = await open(filePath, flags);
    const stat = await handle.stat();
    if (!stat.isFile()) {
      return { ok: false, reason: "Secret file path must refer to a regular file." };
    }
    if (stat.size <= 0 || stat.size > MAX_WEBHOOK_SECRET_BYTES) {
      return {
        ok: false,
        reason: `Secret file must be between 1 and ${MAX_WEBHOOK_SECRET_BYTES} bytes.`,
      };
    }
    buf = Buffer.alloc(MAX_WEBHOOK_SECRET_BYTES + 1);
    let totalRead = 0;
    while (totalRead < buf.length) {
      const { bytesRead } = await handle.read(buf, totalRead, buf.length - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    if (totalRead <= 0 || totalRead > MAX_WEBHOOK_SECRET_BYTES) {
      return {
        ok: false,
        reason: `Secret file must be between 1 and ${MAX_WEBHOOK_SECRET_BYTES} bytes.`,
      };
    }
    let decoded: string;
    try {
      decoded = UTF8_FATAL_DECODER.decode(buf.subarray(0, totalRead));
    } catch {
      return { ok: false, reason: "Secret file must contain valid UTF-8 text." };
    }
    const secret = decoded.replace(/\r?\n$/, "");
    if (secret.trim().length === 0) {
      return { ok: false, reason: "Secret file is empty after stripping trailing newline." };
    }
    if (secret.trim() === REDACTED_VALUE) {
      return { ok: false, reason: "Rejected placeholder secret value (cannot store redaction marker)." };
    }
    return { ok: true, secret, byteCount: totalRead };
  } catch (err) {
    return { ok: false, reason: `Failed to read secret file (${getSafeFsErrorCode(err)}).` };
  } finally {
    buf?.fill(0);
    if (handle) {
      await handle.close().catch(() => {});
    }
  }
}

// --- Workflows ---

function formatWorkflowDetailLines(workflow: CosmosWorkflow): string[] {
  const lines = formatWorkflowBaseLines(workflow);
  if (workflow.eventFilter && Object.keys(workflow.eventFilter).length > 0) {
    const filterJson = JSON.stringify(redactCosmosSecretObject(workflow.eventFilter, MAX_REDACT_DEPTH, isRedactedOutputKey), null, 2);
    lines.push("", "Event Filter (non-reserved fields):", neutralizeUntrustedMarkers(filterJson));
  } else {
    lines.push("Event Filter (non-reserved fields): none");
  }
  if (workflow.description && workflow.description.length > 0) {
    lines.push("", "Description:", neutralizeUntrustedMarkers(workflow.description));
  } else {
    lines.push("Description: none");
  }
  if (workflow.initialInstructions && workflow.initialInstructions.length > 0) {
    lines.push("", "Initial Instructions:", neutralizeUntrustedMarkers(workflow.initialInstructions));
  } else {
    lines.push("Initial Instructions: none");
  }
  return lines;
}

// Interactively creates a Cloud Workflow via guarded one-shot approval.
export async function runCreateWorkflowFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWorkflow | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Workflow requires an interactive TUI main session.", "warning");
    return undefined;
  }
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Creating a Cloud Workflow requires interactive input support.", "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.createWorkflow !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating workflows.", "error");
    return undefined;
  }

  let eventSourceId: string;
  let name: string;
  let expertId: string;
  try {
    const rawEventSourceId = await ctx.ui.input("Event Source ID", "event-source-id", { signal: opSignal });
    if (rawEventSourceId === undefined || opSignal.aborted) return undefined;
    eventSourceId = validateRequiredId(rawEventSourceId, "eventSourceId");

    const rawName = await ctx.ui.input("Workflow name", "My workflow", { signal: opSignal });
    if (rawName === undefined || opSignal.aborted) return undefined;
    const validName = validateSingleLineInput(rawName, "name", { required: true, displayName: true });
    if (!validName) return undefined;
    name = validName;

    const rawExpertId = await ctx.ui.input("Expert ID", "expert-id", { signal: opSignal });
    if (rawExpertId === undefined || opSignal.aborted) return undefined;
    expertId = validateRequiredId(rawExpertId, "expertId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }

  const enabled = await pickFromList(
    ctx,
    "Workflow Enabled State",
    [
      { label: "Enabled", description: "Start running on matching events", value: true },
      { label: "Disabled", description: "Create paused until enabled", value: false },
    ],
    { noun: "states", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
  if (enabled === undefined || opSignal.aborted) return undefined;

  const rawDescription = await ctx.ui.input("Description (optional)", "", { signal: opSignal });
  if (rawDescription === undefined || opSignal.aborted) return undefined;
  const description = rawDescription.trim().length > 0 ? rawDescription : undefined;

  let initialInstructions: string | undefined;
  if (typeof ctx.ui.editor === "function") {
    const rawInstructions = await ctx.ui.editor(
      "Initial instructions (optional — leave blank to omit)",
      "",
      { signal: opSignal },
      { promptStyle: true },
    );
    if (rawInstructions === undefined || opSignal.aborted) return undefined;
    if (rawInstructions.trim().length > 0) {
      initialInstructions = rawInstructions;
    }
  } else {
    ctx.ui?.notify?.("ctx.ui.editor is unavailable; skipping optional initial instructions.", "info");
  }

  let eventFilter: Record<string, unknown> | undefined;
  if (typeof ctx.ui.editor === "function") {
    const rawFilter = await ctx.ui.editor(
      "Event filter JSON (optional — leave blank for none)",
      "",
      { signal: opSignal },
    );
    if (rawFilter === undefined || opSignal.aborted) return undefined;
    if (rawFilter.trim().length > 0) {
      const parsed = parseJsonObjectInput(rawFilter, "eventFilter");
      if (!parsed.ok) {
        ctx.ui?.notify?.(parsed.error, "warning");
        return undefined;
      }
      if (Object.keys(parsed.value).length > 0) {
        eventFilter = parsed.value;
      }
    }
  } else {
    ctx.ui?.notify?.("ctx.ui.editor is unavailable; skipping optional event filter JSON.", "info");
  }

  let perMinuteCreateAgentLimit: number | undefined;
  const rawRateLimit = await ctx.ui.input(
    "Per-minute create agent limit (optional non-negative integer; 0 clears limit; blank omits)",
    "",
    { signal: opSignal },
  );
  if (rawRateLimit === undefined || opSignal.aborted) return undefined;
  if (rawRateLimit.trim().length > 0) {
    const parsedLimit = parseNonNegativeIntInput(rawRateLimit);
    if (parsedLimit === undefined) {
      ctx.ui?.notify?.("Rate limit must be a non-negative safe integer (0 clears limit).", "warning");
      return undefined;
    }
    perMinuteCreateAgentLimit = parsedLimit;
  }

  const createWorkflowFn = client.createWorkflow;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "create_workflow",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => {
      const fields: ApprovalPromptField[] = [
        { label: "Event Source ID", value: eventSourceId, exact: true },
        { label: "Name", value: name, exact: true },
        { label: "Expert ID", value: expertId, exact: true },
        { label: "Enabled", value: enabled ? "yes" : "no" },
      ];
      if (description !== undefined) {
        fields.push({ label: "Description", value: description, kind: "payload" });
      }
      if (initialInstructions !== undefined) {
        fields.push({ label: "Initial Instructions", value: initialInstructions, kind: "payload" });
      }
      if (eventFilter !== undefined) {
        fields.push({ label: "Event Filter", value: "", kind: "json", json: eventFilter });
      }
      if (perMinuteCreateAgentLimit !== undefined) {
        fields.push({
          label: "Per-Minute Agent Limit",
          value: perMinuteCreateAgentLimit === 0 ? "0 (clears limit)" : String(perMinuteCreateAgentLimit),
        });
      }
      return buildActionApprovalPrompt("Create Cosmos Workflow", fields);
    },
    execute: () => createWorkflowFn.call(client, {
      eventSourceId,
      name,
      expertId,
      enabled,
      ...(description !== undefined ? { description } : {}),
      ...(initialInstructions !== undefined ? { initialInstructions } : {}),
      ...(eventFilter !== undefined ? { eventFilter } : {}),
      ...(perMinuteCreateAgentLimit !== undefined ? { perMinuteCreateAgentLimit } : {}),
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  const created = outcome.value;
  ctx.ui?.notify?.(
    `Created workflow ${cleanOneLine(created.name || created.workflowId, created.workflowId, 50)} (id:${cleanOneLine(created.workflowId)}).`,
    "info",
  );
  return created;
}

// Fetches fresh workflow state, stages edits, and updates with optimistic locking and one-shot approval.
export async function runEditWorkflowFlow(
  workflowId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWorkflow | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Editing a Cloud Workflow requires an interactive TUI main session.", "warning");
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(workflowId, "workflowId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.getWorkflow !== "function" || typeof client.updateWorkflow !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support editing workflows.", "error");
    return undefined;
  }
  const workflow = await client.getWorkflow(validId, opSignal);
  if (opSignal.aborted) return undefined;
  if (workflow.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot edit workflow because resourceVersion is missing.", "warning");
    return undefined;
  }
  const expectedVersion = workflow.resourceVersion;

  let nextName: string | undefined;
  let nextEnabled: boolean | undefined;
  let nextInitialInstructions: string | undefined;
  let nextOverrideAutoCleanup: boolean | undefined;
  let nextActorUserId: string | undefined;
  let nextRateLimit: number | undefined;

  for (;;) {
    const stagedCount = [
      nextName,
      nextEnabled,
      nextInitialInstructions,
      nextOverrideAutoCleanup,
      nextActorUserId,
      nextRateLimit,
    ].filter((v) => v !== undefined).length;
    const choice = await pickFromList(
      ctx,
      `Edit Workflow: ${cleanOneLine(workflow.name || validId, validId, 40)} (v${expectedVersion})`,
      [
        {
          label: `Name (${cleanOneLine(nextName ?? workflow.name, "-", 40)})`,
          value: "name" as const,
        },
        {
          label: `Enabled (${(nextEnabled ?? workflow.enabled) ? "yes" : "no"})`,
          value: "enabled" as const,
        },
        {
          label: `Initial Instructions${nextInitialInstructions !== undefined ? " (edited)" : ""}`,
          description: "Opens ctx.ui.editor with current instructions prefilled",
          value: "instructions" as const,
        },
        {
          label: `Override Auto-Cleanup (${nextOverrideAutoCleanup !== undefined ? String(nextOverrideAutoCleanup) : (workflow.overrideAutoCleanupOnIdle !== undefined ? String(workflow.overrideAutoCleanupOnIdle) : "default")})`,
          value: "override_cleanup" as const,
        },
        {
          label: `Actor User ID (${cleanOneLine(nextActorUserId ?? workflow.actorUserId, "-", 40)})`,
          value: "actor_user_id" as const,
        },
        {
          label: `Rate Limit (${nextRateLimit ?? workflow.perMinuteCreateAgentLimit ?? "default"})`,
          value: "rate_limit" as const,
        },
        ...(stagedCount > 0
          ? [{ label: `Apply ${stagedCount} staged change(s)`, value: "apply" as const }]
          : []),
        { label: "Cancel", value: "cancel" as const },
      ],
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
    );
    if (!choice || choice === "cancel" || opSignal.aborted) return undefined;
    if (choice === "apply") break;

    if (choice === "name") {
      if (typeof ctx.ui?.input !== "function") {
        ctx.ui?.notify?.("Editing name requires interactive input support.", "warning");
        continue;
      }
      const raw = await ctx.ui.input(
        `New name (blank keeps "${cleanOneLine(workflow.name, validId, 40)}")`,
        "",
        { signal: opSignal },
      );
      if (raw === undefined || opSignal.aborted) return undefined;
      if (raw.trim().length === 0) continue;
      try {
        const candidate = validateSingleLineInput(raw, "name", { required: true, displayName: true });
        nextName = candidate && candidate !== workflow.name ? candidate : undefined;
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }

    if (choice === "enabled") {
      const picked = await pickFromList(
        ctx,
        "Workflow Enabled State",
        [
          { label: `Keep current (${workflow.enabled ? "yes" : "no"})`, value: "keep" as const },
          { label: "Enable", value: "on" as const },
          { label: "Disable", value: "off" as const },
        ],
        { noun: "states", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
      );
      if (!picked || opSignal.aborted) return undefined;
      nextEnabled = picked === "keep"
        ? undefined
        : (picked === "on") !== workflow.enabled
          ? picked === "on"
          : undefined;
      continue;
    }

    if (choice === "instructions") {
      const edited = await promptEditorPrefill(
        ctx,
        "Initial instructions (unchanged = no-op)",
        nextInitialInstructions ?? workflow.initialInstructions ?? "",
        opSignal,
      );
      if (edited.kind === "cancelled" || opSignal.aborted) return undefined;
      if (edited.kind === "value") {
        nextInitialInstructions = edited.value !== (workflow.initialInstructions ?? "")
          ? edited.value
          : undefined;
      }
      continue;
    }

    if (choice === "override_cleanup") {
      const picked = await pickFromList(
        ctx,
        "Override Auto-Cleanup on Idle",
        [
          { label: "Keep current", value: "keep" as const },
          { label: "True (override auto-cleanup)", value: "true" as const },
          { label: "False (do not override)", value: "false" as const },
        ],
        { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
      );
      if (!picked || opSignal.aborted) return undefined;
      if (picked === "keep") {
        nextOverrideAutoCleanup = undefined;
      } else {
        const nextVal = picked === "true";
        nextOverrideAutoCleanup = nextVal !== workflow.overrideAutoCleanupOnIdle ? nextVal : undefined;
      }
      continue;
    }

    if (choice === "actor_user_id") {
      if (typeof ctx.ui?.input !== "function") {
        ctx.ui?.notify?.("Editing Actor User ID requires interactive input support.", "warning");
        continue;
      }
      const raw = await ctx.ui.input("Actor User ID (blank keeps current)", "", { signal: opSignal });
      if (raw === undefined || opSignal.aborted) return undefined;
      if (raw.trim().length === 0) continue;
      try {
        const candidate = validateRequiredId(raw, "actorUserId");
        nextActorUserId = candidate !== workflow.actorUserId ? candidate : undefined;
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }

    if (choice === "rate_limit") {
      if (typeof ctx.ui?.input !== "function") {
        ctx.ui?.notify?.("Editing rate limit requires interactive input support.", "warning");
        continue;
      }
      const raw = await ctx.ui.input("Per-minute create agent limit (non-negative integer; 0 clears limit; blank keeps current)", "", {
        signal: opSignal,
      });
      if (raw === undefined || opSignal.aborted) return undefined;
      if (raw.trim().length === 0) continue;
      const parsed = parseNonNegativeIntInput(raw);
      if (parsed === undefined) {
        ctx.ui?.notify?.("Rate limit must be a non-negative safe integer (0 clears limit).", "warning");
        continue;
      }
      nextRateLimit = parsed !== workflow.perMinuteCreateAgentLimit ? parsed : undefined;
    }
  }

  const changedFields: string[] = [];
  if (nextName !== undefined) changedFields.push("name");
  if (nextEnabled !== undefined) changedFields.push("enabled");
  if (nextInitialInstructions !== undefined) changedFields.push("initialInstructions");
  if (nextOverrideAutoCleanup !== undefined) changedFields.push("overrideAutoCleanupOnIdle");
  if (nextActorUserId !== undefined) changedFields.push("actorUserId");
  if (nextRateLimit !== undefined) changedFields.push("perMinuteCreateAgentLimit");
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No workflow changes to apply.", "info");
    return undefined;
  }

  const updateWorkflowFn = client.updateWorkflow;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "update_workflow",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => {
      const fields: ApprovalPromptField[] = [
        { label: "Workflow ID", value: validId, exact: true },
        { label: "Expected Resource Version", value: String(expectedVersion), exact: true },
        { label: "Changed Fields", value: "", kind: "json", json: changedFields },
      ];
      if (nextName !== undefined) {
        fields.push({ label: "Current Name", value: workflow.name || "(none)", exact: true });
        fields.push({ label: "New Name", value: nextName, exact: true });
      }
      if (nextEnabled !== undefined) {
        fields.push({
          label: "Enabled",
          value: `${workflow.enabled ? "yes" : "no"} -> ${nextEnabled ? "yes" : "no"}`,
        });
      }
      if (nextOverrideAutoCleanup !== undefined) {
        const currentOverride = workflow.overrideAutoCleanupOnIdle !== undefined
          ? (workflow.overrideAutoCleanupOnIdle ? "yes" : "no")
          : "default";
        fields.push({
          label: "Override Auto-Cleanup",
          value: `${currentOverride} -> ${nextOverrideAutoCleanup ? "yes" : "no"}`,
        });
      }
      if (nextActorUserId !== undefined) {
        fields.push({ label: "Current Actor User ID", value: workflow.actorUserId || "(none)", exact: true });
        fields.push({ label: "New Actor User ID", value: nextActorUserId, exact: true });
      }
      if (nextRateLimit !== undefined) {
        const currentLimit = workflow.perMinuteCreateAgentLimit !== undefined
          ? String(workflow.perMinuteCreateAgentLimit)
          : "default";
        const newLimit = nextRateLimit === 0 ? "0 (clears limit)" : String(nextRateLimit);
        fields.push({ label: "Per-Minute Agent Limit", value: `${currentLimit} -> ${newLimit}` });
      }
      if (nextInitialInstructions !== undefined) {
        fields.push({ label: "Current Initial Instructions", value: workflow.initialInstructions ?? "", kind: "payload", existingValue: true });
        fields.push({ label: "New Initial Instructions", value: nextInitialInstructions, kind: "payload" });
      }
      return buildActionApprovalPrompt("Update Cosmos Workflow", fields);
    },
    execute: () => updateWorkflowFn.call(client, {
      workflowId: validId,
      expectedResourceVersion: expectedVersion,
      ...(nextName !== undefined ? { name: nextName } : {}),
      ...(nextEnabled !== undefined ? { enabled: nextEnabled } : {}),
      ...(nextOverrideAutoCleanup !== undefined ? { overrideAutoCleanupOnIdle: nextOverrideAutoCleanup } : {}),
      ...(nextInitialInstructions !== undefined ? { initialInstructions: nextInitialInstructions } : {}),
      ...(nextActorUserId !== undefined ? { actorUserId: nextActorUserId } : {}),
      ...(nextRateLimit !== undefined ? { perMinuteCreateAgentLimit: nextRateLimit } : {}),
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  const updated = outcome.value;
  ctx.ui?.notify?.(
    `Updated workflow ${cleanOneLine(updated.name || validId, validId, 50)} (v${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}).`,
    "info",
  );
  return updated;
}

// Deletes a Cloud Workflow with optimistic concurrency, destructive approval, and honest 3-list reporting.
export async function runDeleteWorkflowFlow(
  workflowId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<DeleteWorkflowsResult | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a Cloud Workflow requires an interactive TUI main session.", "warning");
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(workflowId, "workflowId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.getWorkflow !== "function" || typeof client.deleteWorkflows !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting workflows.", "error");
    return undefined;
  }
  const workflow = await client.getWorkflow(validId, opSignal);
  if (opSignal.aborted) return undefined;
  if (workflow.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot delete workflow because resourceVersion is missing.", "warning");
    return undefined;
  }
  const expectedVersion = workflow.resourceVersion;
  const deleteWorkflowsFn = client.deleteWorkflows;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "delete_workflow",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => buildActionApprovalPrompt(
      "Delete Cosmos Workflow",
      [
        { label: "Warning", value: `${DESTRUCTIVE_HEADER}: permanently deletes the Cosmos workflow.` },
        { label: "Workflow ID", value: validId, exact: true },
        { label: "Name", value: workflow.name || validId, exact: true },
        { label: "Expected Resource Version", value: String(expectedVersion), exact: true },
      ],
      { header: DESTRUCTIVE_HEADER },
    ),
    execute: () => deleteWorkflowsFn.call(client, {
      workflows: [{ workflowId: validId, expectedResourceVersion: expectedVersion }],
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  const res = outcome.value;
  const deletedList = res.deletedWorkflowIds.length > 0 ? res.deletedWorkflowIds.map((id) => cleanOneLine(id)).join(", ") : "none";
  const failedList = res.failedWorkflowIds.length > 0 ? res.failedWorkflowIds.map((id) => cleanOneLine(id)).join(", ") : "none";
  const notFoundList = res.notFoundWorkflowIds.length > 0 ? res.notFoundWorkflowIds.map((id) => cleanOneLine(id)).join(", ") : "none";
  const summary = `Workflow delete result — deleted: [${deletedList}], failed: [${failedList}], not found: [${notFoundList}].`;
  const confirmed =
    res.deletedWorkflowIds.includes(validId) &&
    res.failedWorkflowIds.length === 0 &&
    res.notFoundWorkflowIds.length === 0;
  ctx.ui?.notify?.(summary, confirmed ? "info" : res.failedWorkflowIds.length > 0 ? "error" : "warning");
  return res;
}

// Browses Cloud Workflows (items first, "Create new workflow" at bottom) with detail, edit, and delete flows.
export async function browseWorkflows(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  filter?: { eventSourceId?: string; expertId?: string },
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listWorkflows !== "function" || typeof client.getWorkflow !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Cloud Workflows.", "error");
    return;
  }
  const res = await client.listWorkflows({
    ...(filter?.eventSourceId ? { eventSourceId: filter.eventSourceId } : {}),
    ...(filter?.expertId ? { expertId: filter.expertId } : {}),
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Workflows are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<CosmosListItem<{ kind: "workflow"; workflow: CosmosWorkflow } | { kind: "create" }>> = [
    ...res.workflows.map((workflow) => ({
      label: `${cleanOneLine(workflow.name || workflow.workflowId, workflow.workflowId, 50)} [${workflow.enabled ? "enabled" : "disabled"}]`,
      description: `src:${cleanOneLine(workflow.eventSourceId, "-")} · exp:${cleanOneLine(workflow.expertId, "-")} · id:${cleanOneLine(workflow.workflowId)}`,
      searchText: `${workflow.workflowId} ${workflow.slug ?? ""} ${workflow.name} ${workflow.eventSourceId} ${workflow.expertId}`,
      value: { kind: "workflow" as const, workflow },
    })),
    ...(canMutate
      ? [{ label: "Create new workflow", description: "Create a new Cloud Workflow (one-shot approval)", value: { kind: "create" as const } }]
      : []),
  ];
  const picked = await pickFromList(ctx, "Cosmos Cloud Workflows", items, {
    noun: "workflows",
    signal: opSignal,
  });
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "create") {
    await runCreateWorkflowFlow(ctx, deps, opSignal);
    return;
  }

  const detail = await client.getWorkflow(picked.workflow.workflowId, opSignal);
  if (opSignal.aborted) return;
  const action = await showDetailCard(ctx, {
    title: `Workflow: ${cleanOneLine(detail.name || detail.workflowId, detail.workflowId, 50)}`,
    lines: formatWorkflowDetailLines(detail),
    ...(canMutate
      ? {
          acceptLabel: "Edit workflow",
          extraActions: [{ label: "Delete workflow", value: "delete" }],
        }
      : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || !canMutate || action === "back") return;
  if (action === "accept") {
    await runEditWorkflowFlow(detail.workflowId, ctx, deps, opSignal);
    return;
  }
  if (action === "delete") {
    await runDeleteWorkflowFlow(detail.workflowId, ctx, deps, opSignal);
  }
}

// --- Webhooks ---

// Strictly allowlisted display fields; never renders secret or raw payload.
function formatWebhookDetailLines(webhook: CosmosWebhook): string[] {
  const lines = [
    `Webhook ID: ${cleanOneLine(webhook.webhookId, "")}`,
    `Type: ${cleanOneLine(webhook.type, "unknown", 48)}`,
    `Active: ${webhook.active ? "yes" : "no"}`,
  ];
  if (webhook.url) lines.push(`URL: ${cleanOneLine(webhook.url, "", 240)}`);
  if (webhook.userId) lines.push(`User ID: ${cleanOneLine(webhook.userId, "")}`);
  if (webhook.tenantId) lines.push(`Tenant ID: ${cleanOneLine(webhook.tenantId, "")}`);
  if (webhook.createdAt) lines.push(`Created At: ${cleanOneLine(webhook.createdAt, "", 48)}`);
  if (webhook.capturedHeaders.length > 0) {
    lines.push(`Captured Headers: ${webhook.capturedHeaders.map((h) => cleanOneLine(h, "")).join(", ")}`);
  } else {
    lines.push("Captured Headers: none");
  }
  if (webhook.description && webhook.description.length > 0) {
    lines.push("", "Description:", neutralizeUntrustedMarkers(webhook.description));
  } else {
    lines.push("Description: none");
  }
  return lines;
}

function formatWebhookSetupLines(webhookId: string, setup: CosmosWebhookSetupInstructions): string[] {
  const lines = [
    `Webhook ID: ${cleanOneLine(webhookId, "")}`,
    `Webhook URL: ${cleanOneLine(setup.webhookUrl, "(none)", 240)}`,
    `Secret Source: ${cleanOneLine(setup.secretSource, "unknown", 40)}`,
  ];
  if (setup.fields.length > 0) {
    lines.push("", "Fields:");
    for (const field of setup.fields) {
      const value = field.secret ? REDACTED_VALUE : neutralizeUntrustedMarkers(field.value);
      lines.push(`  ${cleanOneLine(field.label, "field", 80)}: ${value}`);
    }
  }
  if (setup.steps.length > 0) {
    lines.push("", "Steps:");
    for (let i = 0; i < setup.steps.length; i++) {
      const step = setup.steps[i];
      if (!step) continue;
      lines.push(`${i + 1}. ${cleanOneLine(step.title, "Step", 120)}`);
      if (step.bodyMarkdown.length > 0) {
        lines.push(neutralizeUntrustedMarkers(step.bodyMarkdown));
      }
    }
  }
  return clipTextToBudget(lines.join("\n"), MAX_TRANSCRIPT_TOTAL_CHARS).text.split("\n");
}

// Displays webhook setup instructions with secret fields redacted.
export async function runViewWebhookSetupInstructionsFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  let validId: string;
  try {
    validId = validateRequiredId(webhookId, "webhookId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.getWebhookSetupInstructions !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support webhook setup instructions.", "error");
    return;
  }
  const setup = await client.getWebhookSetupInstructions({ webhookId: validId, signal: opSignal });
  if (opSignal.aborted) return;
  await showDetailCard(ctx, {
    title: `Webhook Setup: ${cleanOneLine(validId, validId, 50)}`,
    lines: formatWebhookSetupLines(validId, setup),
    backLabel: "Back",
    signal: opSignal,
  });
}

// Creates a Cloud Webhook from the 55 creatable types and shows any returned secret ephemerally once.
export async function runCreateWebhookFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWebhook | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Webhook requires an interactive TUI main session.", "warning");
    return undefined;
  }
  if (!hasEphemeralSecretDisplay(ctx)) {
    ctx.ui?.notify?.(
      "Cannot create webhook: ephemeral secret display (ctx.ui.custom) is unavailable in this UI.",
      "warning",
    );
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.createWebhook !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating webhooks.", "error");
    return undefined;
  }

  const webhookType = await pickFromList<CreatableCosmosWebhookType>(
    ctx,
    "Webhook Type",
    CREATABLE_COSMOS_WEBHOOK_TYPES.map((typeName) => ({ label: typeName, value: typeName })),
    { noun: "webhook types", signal: opSignal },
  );
  if (!webhookType || opSignal.aborted) return undefined;

  const rawDescription = typeof ctx.ui?.input === "function"
    ? await ctx.ui.input("Webhook description (optional)", "", { signal: opSignal })
    : "";
  if (rawDescription === undefined || opSignal.aborted) return undefined;
  const description = rawDescription.trim().length > 0 ? rawDescription : undefined;

  let capturedHeaders: string[] = [];
  if (webhookType === "bearer" && typeof ctx.ui?.editor === "function") {
    const rawHeaders = await ctx.ui.editor(
      "Captured headers (optional — one header name per line)",
      "",
      { signal: opSignal },
    );
    if (rawHeaders === undefined || opSignal.aborted) return undefined;
    if (rawHeaders.trim().length > 0) {
      const parsed = parseCapturedHeadersText(rawHeaders);
      if (!parsed.ok) {
        ctx.ui?.notify?.(parsed.error, "warning");
        return undefined;
      }
      capturedHeaders = parsed.headers;
    }
  }

  const createWebhookFn = client.createWebhook;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "create_webhook",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => {
      const fields: ApprovalPromptField[] = [
        { label: "Webhook Type", value: webhookType, exact: true },
      ];
      if (description !== undefined) {
        fields.push({ label: "Description", value: description, kind: "payload" });
      }
      if (capturedHeaders.length > 0) {
        fields.push({ label: "Captured Headers", value: "", kind: "json", json: capturedHeaders });
      }
      return buildActionApprovalPrompt("Create Cosmos Webhook", fields);
    },
    execute: async () => {
      if (!hasEphemeralSecretDisplay(ctx)) {
        return { displayLost: true as const };
      }
      const result = await createWebhookFn.call(client, {
        type: webhookType,
        ...(description !== undefined ? { description } : {}),
        ...(capturedHeaders.length > 0 ? { capturedHeaders } : {}),
        signal: opSignal,
      });
      return { displayLost: false as const, result };
    },
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  if (outcome.value.displayLost) {
    ctx.ui?.notify?.(
      "Cannot create webhook: ephemeral secret display (ctx.ui.custom) became unavailable; webhook was not created.",
      "error",
    );
    return undefined;
  }

  const res = outcome.value.result;
  const createdWebhook = res.webhook;
  const createdId = createdWebhook?.webhookId ?? "";
  let secretDisplayFailed = false;
  if (res.secret.length > 0) {
    const shown = await showEphemeralSecretOnce(ctx, {
      title: "Cosmos Webhook Secret",
      label: createdId.length > 0 ? `Webhook ${createdId}` : `Webhook (${webhookType})`,
      secret: res.secret,
      signal: opSignal,
    });
    if (!shown.shown) {
      secretDisplayFailed = true;
      if (!opSignal.aborted) {
        ctx.ui?.notify?.(
          createdId.length > 0
            ? `Webhook ${cleanOneLine(createdId)} was created, but its secret could not be displayed (${shown.reason}). Do NOT retry create; delete and recreate it from /cosmos webhooks.`
            : `Webhook was created with a secret, but the secret could not be displayed (${shown.reason}). List webhooks to find and delete it before recreating.`,
          "error",
        );
      }
    }
  }
  if (!createdWebhook) {
    if (!opSignal.aborted) {
      ctx.ui?.notify?.(
        res.secret.length > 0
          ? "Webhook create issued a secret, but no usable webhook ID was returned. List webhooks via /cosmos webhooks before retrying."
          : "Webhook create did not return a usable webhook ID. List webhooks via /cosmos webhooks before retrying.",
        "warning",
      );
    }
    return undefined;
  }

  if (!opSignal.aborted) {
    ctx.ui?.notify?.(
      `Created webhook ${cleanOneLine(createdWebhook.webhookId)} [${cleanOneLine(createdWebhook.type, webhookType, 40)}].`,
      secretDisplayFailed ? "warning" : "info",
    );
  }

  let setup = res.setupInstructions;
  if (!setup && typeof client.getWebhookSetupInstructions === "function" && !opSignal.aborted) {
    try {
      setup = await client.getWebhookSetupInstructions({
        webhookId: createdWebhook.webhookId,
        creationContext: { secret: res.secret, webhookUrl: res.url },
        signal: opSignal,
      });
    } catch {
      // Best-effort post-create setup fetch; webhook creation already succeeded.
    }
  }
  if (!opSignal.aborted) {
    if (setup) {
      if (setup.secretSource === "service_provided") {
        ctx.ui?.notify?.(
          `Webhook ${cleanOneLine(createdWebhook.webhookId)} remains inactive until you run /cosmos webhooks set-secret ${cleanOneLine(createdWebhook.webhookId)}.`,
          "warning",
        );
      }
      await showDetailCard(ctx, {
        title: `Webhook Setup: ${cleanOneLine(createdWebhook.webhookId, createdWebhook.webhookId, 50)}`,
        lines: formatWebhookSetupLines(createdWebhook.webhookId, setup),
        backLabel: "Close",
        signal: opSignal,
      });
    } else {
      ctx.ui?.notify?.(
        "Setup instructions are unavailable. View the webhook via /cosmos webhooks.",
        "warning",
      );
    }
  }
  return createdWebhook;
}

// Updates webhook description and/or capturedHeaders using ctx.ui.editor prefills and an explicit clear option.
export async function runUpdateWebhookFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWebhook | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Updating a Cloud Webhook requires an interactive TUI main session.", "warning");
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(webhookId, "webhookId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.getWebhook !== "function" || typeof client.updateWebhook !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating webhooks.", "error");
    return undefined;
  }
  const webhook = await client.getWebhook(validId, opSignal);
  if (opSignal.aborted) return undefined;

  let nextDescription: string | undefined;
  let nextCapturedHeaders: string[] | undefined;

  for (;;) {
    const stagedCount = (nextDescription !== undefined ? 1 : 0) + (nextCapturedHeaders !== undefined ? 1 : 0);
    const headerSummary = nextCapturedHeaders !== undefined
      ? (nextCapturedHeaders.length === 0 ? "cleared" : `${nextCapturedHeaders.length} header(s)`)
      : `${webhook.capturedHeaders.length} header(s)`;
    const choice = await pickFromList(
      ctx,
      `Update Webhook: ${cleanOneLine(validId, validId, 40)}`,
      [
        {
          label: `Edit description${nextDescription !== undefined ? " (edited)" : ""}`,
          description: "Opens ctx.ui.editor with current description prefilled",
          value: "description" as const,
        },
        {
          label: `Edit captured headers (${headerSummary})`,
          description: "Opens ctx.ui.editor with one header per line",
          value: "headers" as const,
        },
        {
          label: "Clear captured headers",
          description: "Explicitly remove all captured headers",
          value: "clear_headers" as const,
        },
        ...(stagedCount > 0
          ? [{ label: `Apply ${stagedCount} staged change(s)`, value: "apply" as const }]
          : []),
        { label: "Cancel", value: "cancel" as const },
      ],
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
    );
    if (!choice || choice === "cancel" || opSignal.aborted) return undefined;
    if (choice === "apply") break;

    if (choice === "description") {
      const edited = await promptEditorPrefill(
        ctx,
        "Webhook description (unchanged = no-op)",
        nextDescription ?? webhook.description ?? "",
        opSignal,
      );
      if (edited.kind === "cancelled" || opSignal.aborted) return undefined;
      if (edited.kind === "value") {
        nextDescription = edited.value !== (webhook.description ?? "") ? edited.value : undefined;
      }
      continue;
    }

    if (choice === "headers") {
      const prefill = (nextCapturedHeaders ?? webhook.capturedHeaders).join("\n");
      const edited = await promptEditorPrefill(
        ctx,
        "Captured headers (one per line; unchanged = no-op)",
        prefill,
        opSignal,
      );
      if (edited.kind === "cancelled" || opSignal.aborted) return undefined;
      if (edited.kind === "value") {
        const parsed = parseCapturedHeadersText(edited.value);
        if (!parsed.ok) {
          ctx.ui?.notify?.(parsed.error, "warning");
          continue;
        }
        const sameAsCurrent =
          parsed.headers.length === webhook.capturedHeaders.length &&
          parsed.headers.every((h, idx) => h === webhook.capturedHeaders[idx]);
        nextCapturedHeaders = sameAsCurrent ? undefined : parsed.headers;
      }
      continue;
    }

    if (choice === "clear_headers") {
      nextCapturedHeaders = webhook.capturedHeaders.length > 0 ? [] : undefined;
    }
  }

  const changedFields: string[] = [];
  if (nextDescription !== undefined) changedFields.push("description");
  if (nextCapturedHeaders !== undefined) changedFields.push("capturedHeaders");
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No webhook changes to apply.", "info");
    return undefined;
  }

  const updateWebhookFn = client.updateWebhook;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "update_webhook",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => {
      const fields: ApprovalPromptField[] = [
        { label: "Webhook ID", value: validId, exact: true },
        { label: "Changed Fields", value: "", kind: "json", json: changedFields },
      ];
      if (nextDescription !== undefined) {
        fields.push({ label: "Current Description", value: webhook.description ?? "", kind: "payload", existingValue: true });
        fields.push({ label: "New Description", value: nextDescription, kind: "payload" });
      }
      if (nextCapturedHeaders !== undefined) {
        fields.push({ label: "Current Captured Headers", value: "", kind: "json", json: webhook.capturedHeaders });
        fields.push({ label: "New Captured Headers", value: "", kind: "json", json: nextCapturedHeaders });
      }
      return buildActionApprovalPrompt("Update Cosmos Webhook", fields);
    },
    execute: () => updateWebhookFn.call(client, {
      webhookId: validId,
      ...(nextDescription !== undefined ? { description: nextDescription } : {}),
      ...(nextCapturedHeaders !== undefined ? { capturedHeaders: nextCapturedHeaders } : {}),
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  ctx.ui?.notify?.(`Updated webhook ${cleanOneLine(validId)}.`, "info");
  return outcome.value.webhook;
}

// Deletes a Cloud Webhook with destructive approval and reconciles status via reconcileDeletion.
export async function runDeleteWebhookFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<DeleteWebhooksResult | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a Cloud Webhook requires an interactive TUI main session.", "warning");
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(webhookId, "webhookId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.getWebhook !== "function" || typeof client.deleteWebhooks !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting webhooks.", "error");
    return undefined;
  }
  const webhook = await client.getWebhook(validId, opSignal);
  if (opSignal.aborted) return undefined;
  const deleteWebhooksFn = client.deleteWebhooks;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "delete_webhook",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => buildActionApprovalPrompt(
      "Delete Cosmos Webhook",
      [
        { label: "Warning", value: `${DESTRUCTIVE_HEADER}: permanently deletes the Cosmos webhook.` },
        { label: "Webhook ID", value: validId, exact: true },
        { label: "Type", value: webhook.type, exact: true },
        { label: "Description", value: webhook.description || "(none)", kind: "payload", existingValue: true },
        { label: "URL", value: webhook.url || "(none)", exact: true },
      ],
      { header: DESTRUCTIVE_HEADER },
    ),
    execute: () => deleteWebhooksFn.call(client, { webhookIds: [validId], signal: opSignal }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  const res = outcome.value;
  const status = reconcileDeletion(validId, res.deletedWebhookIds, res.failedWebhookIds);
  if (status === "confirmed") {
    ctx.ui?.notify?.(`Deleted webhook ${cleanOneLine(validId)}.`, "info");
  } else if (status === "failed") {
    ctx.ui?.notify?.(`Failed to delete webhook ${cleanOneLine(validId)}.`, "error");
  } else {
    ctx.ui?.notify?.(`Webhook deletion unconfirmed for ${cleanOneLine(validId)} (not reported in deleted or failed lists).`, "warning");
  }
  return res;
}

// Strict TUI-only secret boundary: collects secret inside prepare (after owner/epoch checks) and suppresses raw errors.
export async function runSetWebhookSecretFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opts: { fromFile?: string; opSignal?: AbortSignal } = {},
): Promise<CosmosWebhook | undefined> {
  const opSignal = opts.opSignal ?? deps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Setting a webhook secret requires an interactive TUI main session.", "warning");
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(webhookId, "webhookId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.setWebhookSecret !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support setting webhook secrets.", "error");
    return undefined;
  }
  const setWebhookSecretFn = client.setWebhookSecret;
  const preparedRef: { secret: string | undefined; sourceLabel: string } = {
    secret: undefined,
    sourceLabel: "",
  };
  let prepareCancelReason: string | undefined;
  try {
    const outcome = await runGuardedTuiOnlyMutation<
      { webhook: CosmosWebhook },
      { secret: string | undefined; sourceLabel: string }
    >({
      action: "set_webhook_secret",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      prepare: async () => {
        if (opts.fromFile !== undefined) {
          const fileRes = await readSecretFromFile(opts.fromFile);
          if (!fileRes.ok) {
            prepareCancelReason = fileRes.reason;
            throw SECRET_PREPARE_ABORT;
          }
          preparedRef.secret = fileRes.secret;
          preparedRef.sourceLabel = `local file ${opts.fromFile} (${fileRes.byteCount} bytes)`;
          return preparedRef;
        }
        const secretRes = await requestMaskedSecretInput(
          ctx,
          `Webhook secret for ${cleanOneLine(validId, validId, 40)} (masked)`,
          undefined,
          opSignal,
        );
        if (!secretRes.ok) {
          prepareCancelReason = secretRes.reason;
          throw SECRET_PREPARE_ABORT;
        }
        if (secretRes.value.trim() === REDACTED_VALUE) {
          prepareCancelReason = "Rejected placeholder secret value (cannot store redaction marker).";
          throw SECRET_PREPARE_ABORT;
        }
        preparedRef.secret = secretRes.value;
        preparedRef.sourceLabel = "masked TUI input";
        return preparedRef;
      },
      buildPrompt: (prepared) => buildActionApprovalPrompt("Set Cosmos Webhook Secret", [
        { label: "Webhook ID", value: validId, exact: true },
        { label: "Source", value: prepared.sourceLabel, exact: true },
        { label: "Secret", value: MASKED_SECRET_APPROVAL_PLACEHOLDER },
      ]),
      execute: (prepared) => {
        const secretToSend = prepared.secret;
        prepared.secret = undefined;
        if (secretToSend === undefined) {
          throw new Error("Secret value was cleared before execution.");
        }
        return setWebhookSecretFn.call(client, {
          webhookId: validId,
          secret: secretToSend,
          signal: opSignal,
        });
      },
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      return undefined;
    }
    ctx.ui?.notify?.(`Updated secret for webhook ${cleanOneLine(validId)}.`, "info");
    return outcome.value.webhook;
  } catch (err) {
    if (err === SECRET_PREPARE_ABORT && prepareCancelReason !== undefined) {
      ctx.ui?.notify?.(
        prepareCancelReason,
        prepareCancelReason.toLowerCase().includes("cancelled") ? "info" : "warning",
      );
      return undefined;
    }
    ctx.ui?.notify?.(
      "Webhook secret update was not confirmed and may have taken effect (error details suppressed to protect secret values).",
      "error",
    );
    return undefined;
  } finally {
    preparedRef.secret = undefined;
  }
}

// Browses Cloud Webhooks (items first, "Create new webhook" at bottom) with allowlisted detail and secret-safe actions.
export async function browseWebhooks(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listWebhooks !== "function" || typeof client.getWebhook !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Cloud Webhooks.", "error");
    return;
  }
  const res = await client.listWebhooks(opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Webhooks are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<CosmosListItem<{ kind: "webhook"; webhook: CosmosWebhook } | { kind: "create" }>> = [
    ...res.webhooks.map((webhook) => ({
      label: `${cleanOneLine(webhook.type, "unknown", 32)} [${webhook.active ? "active" : "inactive"}]`,
      description: `${webhook.description ? `${cleanOneLine(webhook.description, "", 60)} · ` : ""}id:${cleanOneLine(webhook.webhookId)}`,
      searchText: `${webhook.webhookId} ${webhook.type} ${webhook.description ?? ""}`,
      value: { kind: "webhook" as const, webhook },
    })),
    ...(canMutate
      ? [{ label: "Create new webhook", description: "Create a new Cloud Webhook (one-shot approval)", value: { kind: "create" as const } }]
      : []),
  ];
  const picked = await pickFromList(ctx, "Cosmos Cloud Webhooks", items, {
    noun: "webhooks",
    signal: opSignal,
  });
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "create") {
    await runCreateWebhookFlow(ctx, deps, opSignal);
    return;
  }

  const detail = await client.getWebhook(picked.webhook.webhookId, opSignal);
  if (opSignal.aborted) return;
  const action = await showDetailCard(ctx, {
    title: `Webhook: ${cleanOneLine(detail.webhookId, detail.webhookId, 50)}`,
    lines: formatWebhookDetailLines(detail),
    acceptLabel: "View setup instructions",
    ...(canMutate
      ? {
          extraActions: [
            { label: "Update webhook", value: "update" },
            { label: "Set secret (TUI-only)", value: "set_secret" },
            { label: "Delete webhook", value: "delete" },
          ],
        }
      : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;
  if (action === "accept") {
    await runViewWebhookSetupInstructionsFlow(detail.webhookId, ctx, deps, opSignal);
    return;
  }
  if (!canMutate) return;
  if (action === "update") {
    await runUpdateWebhookFlow(detail.webhookId, ctx, deps, opSignal);
    return;
  }
  if (action === "set_secret") {
    await runSetWebhookSecretFlow(detail.webhookId, ctx, deps, { opSignal });
    return;
  }
  if (action === "delete") {
    await runDeleteWebhookFlow(detail.webhookId, ctx, deps, opSignal);
  }
}

// --- Integrations ---

function formatIntegrationDetailLines(integration: CosmosIntegration): string[] {
  const statusText = cleanOneLine(integration.statusLabel || integration.statusKind, "unknown", 60);
  const lines = [
    `ID: ${cleanOneLine(integration.id, "")}`,
    `Label: ${cleanOneLine(integration.label, integration.id, MAX_LABEL_CHARS)}`,
    `Status: ${statusText}`,
    `Connected: ${integration.connected ? "yes" : "no"}`,
  ];
  if (integration.rejectedActionCount > 0) {
    lines.push(`Rejected Actions: ${integration.rejectedActionCount} (invalid non-https URL)`);
  }
  if (integration.description.length > 0) {
    lines.push("", "Description:", neutralizeUntrustedMarkers(integration.description));
  }
  if (integration.details.length > 0) {
    lines.push("", "Details (redacted):");
    for (const detail of integration.details) {
      lines.push(`  ${cleanOneLine(detail.label || detail.key, "detail", 80)}: ${neutralizeUntrustedMarkers(detail.value)}`);
    }
  }
  if (integration.actions.length > 0) {
    lines.push("", "Actions:");
    for (const act of integration.actions) {
      const urlNote = act.url ? ` (${cleanOneLine(act.url, "", 200)})` : "";
      lines.push(`  ${cleanOneLine(act.label || act.kind, act.kind, 80)} [${cleanOneLine(act.kind, "", 40)}]${urlNote}`);
    }
  }
  return lines;
}

// Invokes a server-advertised integration action with guarded approval; never auto-opens a browser.
export async function runInvokeIntegrationActionFlow(
  integrationId: string,
  kind: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opts: { actionLabel?: string; integrationLabel?: string; opSignal?: AbortSignal } = {},
): Promise<InvokeIntegrationActionResult | undefined> {
  const opSignal = opts.opSignal ?? deps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Invoking an integration action requires an interactive TUI main session.", "warning");
    return undefined;
  }
  let validIntegrationId: string;
  let validKind: string;
  try {
    validIntegrationId = validateRequiredId(integrationId, "integrationId");
    validKind = validateRequiredId(kind, "kind");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.invokeIntegrationAction !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support invoking integration actions.", "error");
    return undefined;
  }
  const invokeFn = client.invokeIntegrationAction;
  const isDisconnect = validKind.toLowerCase() === "disconnect";
  const outcome = await runGuardedTuiOnlyMutation({
    action: "invoke_integration_action",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => {
      const fields: ApprovalPromptField[] = [
        ...(isDisconnect
          ? [{ label: "Warning", value: `${DESTRUCTIVE_HEADER}: disconnects the Cosmos integration.` }]
          : []),
        { label: "Integration ID", value: validIntegrationId, exact: true },
        ...(opts.integrationLabel ? [{ label: "Integration", value: opts.integrationLabel, exact: true }] : []),
        { label: "Action Kind", value: validKind, exact: true },
        ...(opts.actionLabel ? [{ label: "Action Label", value: opts.actionLabel, exact: true }] : []),
      ];
      return buildActionApprovalPrompt(
        isDisconnect ? "Disconnect Cosmos Integration" : "Invoke Cosmos Integration Action",
        fields,
        isDisconnect ? { header: DESTRUCTIVE_HEADER } : undefined,
      );
    },
    execute: () => invokeFn.call(client, {
      integrationId: validIntegrationId,
      kind: validKind,
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  const res = outcome.value;
  let safeUrl = "";
  if (res.urlToOpen.length > 0) {
    safeUrl = validateIntegrationHttpsUrl(res.urlToOpen, "url_to_open", "/cloud-integrations/invoke-action");
  }
  const safeMessage = res.message.length > 0 ? neutralizeUntrustedMarkers(res.message) : "";
  if (safeUrl || safeMessage) {
    const lines = [
      `Integration ID: ${cleanOneLine(validIntegrationId)}`,
      `Action: ${cleanOneLine(validKind)}`,
      ...(safeMessage ? ["", "Message:", safeMessage] : []),
      ...(safeUrl ? ["", `URL to open (not opened automatically): ${safeUrl}`] : []),
    ];
    await showDetailCard(ctx, {
      title: `Integration Action: ${cleanOneLine(validIntegrationId)}/${cleanOneLine(validKind)}`,
      lines,
      backLabel: "Close",
      signal: opSignal,
    });
  } else {
    ctx.ui?.notify?.(
      `Invoked integration action ${cleanOneLine(validKind)} on ${cleanOneLine(validIntegrationId)}.`,
      "info",
    );
  }
  return res;
}

// Paginated read-only browser for Slack channels (max 20 pages, cycle-guarded nextCursor).
export async function browseSlackChannels(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listSlackChannels !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing Slack channels.", "error");
    return;
  }

  const channels: CosmosSlackChannel[] = [];
  const seenCursors = new Set<string>();
  let cursor: string | undefined;
  let nextCursor = "";
  let pagesLoaded = 0;

  for (;;) {
    if (pagesLoaded < MAX_SLACK_CHANNEL_PAGES && (pagesLoaded === 0 || cursor !== undefined)) {
      const res = await client.listSlackChannels({
        ...(cursor !== undefined ? { cursor } : {}),
        limit: settings.defaultListLimit,
        signal: opSignal,
      });
      if (opSignal.aborted) return;
      pagesLoaded += 1;
      channels.push(...res.channels);
      if (res.error.length > 0) {
        ctx.ui?.notify?.(`Slack channel listing error: ${cleanOneLine(res.error, "unknown", 160)}`, "warning");
        nextCursor = "";
      } else if (res.nextCursor.length > 0 && seenCursors.has(res.nextCursor)) {
        ctx.ui?.notify?.("Stopped Slack channel pagination: repeated cursor detected.", "warning");
        nextCursor = "";
      } else if (res.nextCursor.length > 0 && pagesLoaded >= MAX_SLACK_CHANNEL_PAGES) {
        ctx.ui?.notify?.(`Reached maximum of ${MAX_SLACK_CHANNEL_PAGES} Slack channel pages.`, "info");
        nextCursor = "";
      } else {
        nextCursor = res.nextCursor;
        if (nextCursor.length > 0) seenCursors.add(nextCursor);
      }
      cursor = undefined;
    }

    const items: Array<CosmosListItem<{ kind: "channel"; channel: CosmosSlackChannel } | { kind: "more" }>> = [
      ...channels.map((ch) => ({
        label: `#${cleanOneLine(ch.name || ch.id, ch.id, 60)}`,
        description: `${ch.isPrivate ? "private" : "public"} · ${ch.isMember ? "member" : "not member"} · id:${cleanOneLine(ch.id)}`,
        searchText: `${ch.id} ${ch.name}`,
        value: { kind: "channel" as const, channel: ch },
      })),
      ...(nextCursor.length > 0
        ? [{ label: "Load next page", description: `Page ${pagesLoaded + 1} of max ${MAX_SLACK_CHANNEL_PAGES}`, value: { kind: "more" as const } }]
        : []),
    ];
    const picked = await pickFromList(ctx, `Slack Channels (${channels.length})`, items, {
      noun: "Slack channels",
      signal: opSignal,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "more") {
      cursor = nextCursor;
      continue;
    }
    const ch = picked.channel;
    await showDetailCard(ctx, {
      title: `Slack Channel: #${cleanOneLine(ch.name || ch.id, ch.id, 50)}`,
      lines: [
        `Channel ID: ${cleanOneLine(ch.id, "")}`,
        `Name: ${cleanOneLine(ch.name, "-")}`,
        `Private: ${ch.isPrivate ? "yes" : "no"}`,
        `Member: ${ch.isMember ? "yes" : "no"}`,
      ],
      backLabel: "Back",
      signal: opSignal,
    });
    return;
  }
}

// Browses Cloud Integrations with redacted details, Slack channel browser, and guarded action invocation.
export async function browseIntegrations(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listIntegrations !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Cloud Integrations.", "error");
    return;
  }
  const res = await client.listIntegrations(opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Integrations are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<CosmosListItem<{ kind: "integration"; integration: CosmosIntegration } | { kind: "slack" }>> = [
    ...res.integrations.map((integration) => ({
      label: `${cleanOneLine(integration.label || integration.id, integration.id, 50)} [${cleanOneLine(integration.statusLabel || (integration.connected ? "connected" : "disconnected"), "unknown", 24)}]`,
      description: `id:${cleanOneLine(integration.id)}${integration.description ? ` · ${cleanOneLine(integration.description, "", 80)}` : ""}`,
      searchText: `${integration.id} ${integration.label} ${integration.description} ${integration.statusKind} ${integration.statusLabel}`,
      value: { kind: "integration" as const, integration },
    })),
    { label: "Browse Slack channels", description: "Paginated read-only Slack channel list", value: { kind: "slack" as const } },
  ];
  const picked = await pickFromList(ctx, "Cosmos Cloud Integrations", items, {
    noun: "integrations",
    signal: opSignal,
  });
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "slack") {
    await browseSlackChannels(ctx, deps, opSignal);
    return;
  }

  const integration = picked.integration;
  const actionMap = new Map<string, CosmosIntegrationAction>();
  const extraActions: Array<{ label: string; value: string }> = [];
  if (integration.id.toLowerCase() === "slack" || integration.label.toLowerCase().includes("slack")) {
    extraActions.push({ label: "Browse Slack channels", value: "__slack_channels__" });
  }
  if (canMutate) {
    for (let i = 0; i < integration.actions.length; i++) {
      const act = integration.actions[i];
      if (!act) continue;
      const key = `action:${i}`;
      actionMap.set(key, act);
      extraActions.push({
        label: `${cleanOneLine(act.label || act.kind, act.kind, 60)} [${cleanOneLine(act.kind, "", 40)}]`,
        value: key,
      });
    }
  }
  const chosen = await showDetailCard(ctx, {
    title: `Integration: ${cleanOneLine(integration.label || integration.id, integration.id, 50)}`,
    lines: formatIntegrationDetailLines(integration),
    ...(extraActions.length > 0 ? { extraActions } : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || chosen === "back") return;
  if (chosen === "__slack_channels__") {
    await browseSlackChannels(ctx, deps, opSignal);
    return;
  }
  const selectedAction = actionMap.get(chosen);
  if (!selectedAction || !canMutate) return;
  await runInvokeIntegrationActionFlow(integration.id, selectedAction.kind, ctx, deps, {
    actionLabel: selectedAction.label,
    integrationLabel: integration.label,
    opSignal,
  });
}
