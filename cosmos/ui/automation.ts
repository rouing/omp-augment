/**
 * @module cosmos/ui/automation
 * Interactive UI flows and read-only link inspectors for Cloud Skills, Event Sources/Triggers,
 * Cloud Events, Workflows, Webhooks, and Integrations.
 */

import {
  MAX_REDACT_DEPTH,
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  asNumber,
  asRawString,
  asStringArray,
  isPlainObject,
  isRedactedOutputKey,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import {
  MAX_WEBHOOK_CAPTURED_HEADERS,
  MAX_WEBHOOK_HEADER_NAME_CHARS,
  getWebhook,
  getWebhookSetupInstructions,
  getWorkflow,
  listIntegrations,
  listSlackChannels,
  listWebhooks,
  listWorkflows,
  setWebhookSecret,
  validateIntegrationHttpsUrl,
} from "../client/automation.ts";
import {
  getEventSource,
  getSkill,
  listEventSources,
  listEvents,
  listSkills,
  previewSkillImport,
} from "../client/skills-triggers.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_TRIGGER_HEADER,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  cleanOneLine,
  clipTextToBudget,
  formatUntrustedCardLines,
  formatUntrustedEventPayload,
  formatUntrustedSkillFiles,
  neutralizeUntrustedMarkers,
  redactCosmosSecretObject,
} from "../format.ts";
import { isInteractiveTuiMainSession } from "../guards.ts";
import {
  invokeIntegrationMutationSpec,
  manageSkillsMutationSpec,
  manageTriggersMutationSpec,
  manageWebhookMutationSpec,
} from "../mutations/automation.ts";
import { deleteResourceMutationSpec } from "../mutations/destructive.ts";
import {
  cancelledMutation,
  preparedMutation,
  type TuiOnlyMutationSpec,
} from "../mutations/types.ts";
import { validateRequiredId, validateSingleLineInput } from "../tools-shared.ts";
import {
  COSMOS_EVENT_SOURCE_TYPE_CODE,
  CREATABLE_COSMOS_WEBHOOK_TYPES,
  isRecord,
  type CosmosCloudEvent,
  type CosmosEventSource,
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
} from "../types.ts";
import {
  MASKED_SECRET_APPROVAL_PLACEHOLDER,
  MAX_DESCRIPTION_CHARS,
  MAX_LABEL_CHARS,
  NO_FILTER_VALUE,
  hasEphemeralSecretDisplay,
  pickFromList,
  promptOptionalLineInput,
  promptRequiredLineInput,
  promptSingleLineInput,
  promptStructuredEditor,
  promptTextContent,
  readBoundedUtf8File,
  requestMaskedSecretInput,
  resolveUiSpaceId,
  runLinkInspection,
  runUiMutation,
  showDetailCard,
  showEphemeralSecretOnce,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiFlowDeps,
} from "../ui-core.ts";

const DEFAULT_SKILL_FILENAME = "SKILL.md";
const EVENT_SOURCE_TYPES = Object.keys(COSMOS_EVENT_SOURCE_TYPE_CODE) as Array<
  Exclude<CosmosEventSourceType, "unknown">
>;

function latestVersionFrom(
  detail: CosmosSkillDetail,
): CosmosSkillDetail["versions"][number] | undefined {
  let latest: CosmosSkillDetail["versions"][number] | undefined;
  for (const v of detail.versions) {
    if (!latest || v.number > latest.number) latest = v;
  }
  return latest;
}

function formatSkillMetadataLines(detail: CosmosSkillDetail): string[] {
  const { skill, current, versions } = detail;
  const activeVersion = current ?? latestVersionFrom(detail);
  const spaces =
    skill.spaceIds.length > 0 ? skill.spaceIds.map((id) => cleanOneLine(id)).join(", ") : "none";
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
  if (skill.resourceVersion !== undefined)
    lines.push(`Resource Version: ${String(skill.resourceVersion)}`);
  if (skill.updatedAt) lines.push(`Updated: ${cleanOneLine(skill.updatedAt, "", 40)}`);
  if (skill.description.trim().length > 0) {
    lines.push(`Description: ${cleanOneLine(skill.description, "", MAX_DESCRIPTION_CHARS)}`);
  }
  if (activeVersion && activeVersion.checks.length > 0) {
    lines.push("", "Checks:");
    for (const check of activeVersion.checks) {
      const msg = check.message ? ` — ${cleanOneLine(check.message, "", 160)}` : "";
      lines.push(
        `  [${cleanOneLine(check.status, "unknown", 24)}] ${cleanOneLine(check.name, "check", 60)}${msg}`,
      );
    }
  }
  if (versions.length > 0) {
    lines.push("", `Versions (${versions.length}):`);
    for (const v of versions.slice(0, 10)) {
      const note = v.changeNote ? ` — ${cleanOneLine(v.changeNote, "", 100)}` : "";
      lines.push(
        `  v${v.number} [${cleanOneLine(v.state, "unknown", 24)}] (${v.fileCount} files)${note}`,
      );
    }
  }
  return lines;
}

function formatSkillDetailLines(detail: CosmosSkillDetail): string[] {
  const activeVersion = detail.current ?? latestVersionFrom(detail);
  const lines = formatSkillMetadataLines(detail);
  if (activeVersion && activeVersion.files.length > 0) {
    lines.push("", formatUntrustedSkillFiles(activeVersion.files));
  }
  return lines;
}

function formatEventSourceActiveLabel(active: boolean | undefined): string {
  if (active === undefined) return "unknown";
  return active ? "active" : "inactive";
}

function formatEventSourceDetailLines(source: CosmosEventSource): string[] {
  const activeText = source.active === undefined ? "unknown" : source.active ? "yes" : "no";
  const lines = [
    `Link: cosmos:trigger/${cleanOneLine(source.eventSourceId)}`,
    `ID: ${cleanOneLine(source.eventSourceId)}`,
    `Name: ${cleanOneLine(source.name, source.eventSourceId, MAX_LABEL_CHARS)}`,
    `Type: ${cleanOneLine(source.eventSourceType, "unknown", 32)}`,
    `Active: ${activeText}`,
  ];
  if (source.slug) lines.push(`Slug: ${cleanOneLine(source.slug, "-", 80)}`);
  if (source.resourceVersion !== undefined)
    lines.push(`Resource Version: ${String(source.resourceVersion)}`);
  const redactedJson = JSON.stringify(
    redactCosmosSecretObject(source.config, MAX_REDACT_DEPTH, isRedactedOutputKey),
    null,
    2,
  );
  lines.push("", "Config (redacted):", neutralizeUntrustedMarkers(redactedJson));
  return lines;
}

function parseJsonObjectInput(
  raw: string,
  fieldLabel: string,
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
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
      {
        label: "Specific Space(s)",
        description: "Share only with the Space IDs you enter",
        value: "spaces" as const,
      },
      {
        label: "ALL SPACES",
        description: "ALL SPACES (all spaces in tenant)",
        value: "all" as const,
      },
    ],
    { noun: "scope options", signal: opSignal },
  );
  if (!scopeChoice || opSignal.aborted) return undefined;
  if (scopeChoice === "all") return { allSpaces: true };
  const raw = await promptSingleLineInput(ctx, "Space IDs (comma-separated)", {
    placeholder: "space-id-1, space-id-2",
    signal: opSignal,
  });
  if (raw === undefined || opSignal.aborted) return undefined;
  const ids = raw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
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
        ? [
            {
              label: `Done (${selected.size} selected)`,
              description: "Proceed to scope selection",
              value: "__done__",
            },
          ]
        : []),
      {
        label: `Select all (${candidates.length})`,
        description: "Import every discovered skill",
        value: "__all__",
      },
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

/**
 * Read-only link inspector for a Cloud Skill.
 * Displays scrubbed metadata and untrusted-framed file previews for the active or latest version.
 */
export async function inspectCosmosSkill(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  skillId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos skill", async (transport) => {
    const validSkillId = validateRequiredId(skillId, "skillId");
    const detail = await getSkill(transport, validSkillId, opSignal);
    if (opSignal.aborted) return undefined;
    const activeVersion = detail.current ?? latestVersionFrom(detail);
    const fileLines =
      activeVersion && activeVersion.files.length > 0
        ? ["", formatUntrustedSkillFiles(activeVersion.files)]
        : [];
    return {
      title: `Skill: ${cleanOneLine(detail.skill.slug || detail.skill.skillId, detail.skill.skillId, 50)}`,
      lines: [
        ...formatUntrustedCardLines(UNTRUSTED_SKILL_HEADER, formatSkillMetadataLines(detail)),
        ...fileLines,
      ],
    };
  });
}

/**
 * Read-only link inspector for a Cloud Event Source (trigger).
 * Displays secret-redacted configuration inside untrusted card framing with no mutating actions.
 */
export async function inspectCosmosEventSource(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  eventSourceId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos trigger", async (transport) => {
    const validId = validateRequiredId(eventSourceId, "eventSourceId");
    const source = await getEventSource(transport, validId, opSignal);
    if (opSignal.aborted) return undefined;
    return {
      title: `Trigger: ${cleanOneLine(source.name || source.eventSourceId, source.eventSourceId, 50)}`,
      lines: formatUntrustedCardLines(
        UNTRUSTED_TRIGGER_HEADER,
        formatEventSourceDetailLines(source),
      ),
    };
  });
}

const RFC_HEADER_NAME_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const MAX_INSPECT_FILTER_KEYS = 20;

function formatInspectHeaderNames(headers: readonly string[]): string {
  if (headers.length === 0) return "none";
  const valid: string[] = [];
  let omitted = 0;
  for (const raw of headers) {
    if (
      raw.length > 0 &&
      raw.length <= MAX_WEBHOOK_HEADER_NAME_CHARS &&
      RFC_HEADER_NAME_TOKEN_RE.test(raw)
    ) {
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
      typeof workflow.overrideAutoCleanupOnIdle === "boolean"
        ? workflow.overrideAutoCleanupOnIdle
        : undefined,
  });
  const createdAt = asRawString(workflow.createdAt);
  const updatedAt = asRawString(workflow.updatedAt);
  if (createdAt) lines.push(`Created At: ${cleanOneLine(createdAt, "", 48)}`);
  if (updatedAt) lines.push(`Updated At: ${cleanOneLine(updatedAt, "", 48)}`);
  const filterKeys = isPlainObject(workflow.eventFilter) ? Object.keys(workflow.eventFilter) : [];
  if (filterKeys.length > 0) {
    const shownKeys = filterKeys
      .slice(0, MAX_INSPECT_FILTER_KEYS)
      .map((k) => cleanOneLine(k, "(key)", 64));
    const suffix =
      filterKeys.length > MAX_INSPECT_FILTER_KEYS
        ? ` … (+${filterKeys.length - MAX_INSPECT_FILTER_KEYS} more)`
        : "";
    lines.push(
      `Event Filter Keys (${filterKeys.length}): ${shownKeys.join(", ")}${suffix} (values omitted)`,
    );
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
  lines.push(
    `Captured Headers: ${formatInspectHeaderNames(asStringArray(webhook.capturedHeaders))}`,
  );
  const description = asRawString(webhook.description);
  lines.push(
    description && description.length > 0
      ? `Description: ${cleanOneLine(description, "", MAX_DESCRIPTION_CHARS)}`
      : "Description: none",
  );
  return lines;
}

/**
 * Read-only link inspector for a Cloud Workflow.
 * Displays redacted metadata summary inside untrusted card framing without raw prompt/filter values or mutations.
 */
export function inspectCosmosWorkflow(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  workflowId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos workflow", async (transport) => {
    const validId = validateRequiredId(workflowId, "workflowId");
    const rawWorkflow = await getWorkflow(transport, validId, opSignal);
    if (opSignal.aborted) return undefined;
    const redactedWorkflow = redactSecretLeaves(rawWorkflow);
    const workflow = isPlainObject(redactedWorkflow) ? redactedWorkflow : {};
    const workflowIdValue = asRawString(workflow.workflowId) ?? validId;
    const workflowName = asRawString(workflow.name) ?? "";
    return {
      title: `Workflow: ${cleanOneLine(workflowName || workflowIdValue, workflowIdValue, 50)}`,
      lines: formatUntrustedCardLines(
        UNTRUSTED_WORKFLOW_LABEL,
        formatWorkflowInspectLines(workflow),
      ),
    };
  });
}

/**
 * Read-only link inspector for a Cloud Webhook.
 * Displays allowlisted metadata inside untrusted card framing; never exposes secrets, URLs, or header values.
 */
export function inspectCosmosWebhook(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  webhookId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos webhook", async (transport) => {
    const validId = validateRequiredId(webhookId, "webhookId");
    const rawWebhook = await getWebhook(transport, validId, opSignal);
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

async function runCreateSkillFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cloud Skill requires an interactive TUI main session.", "warning");
    return;
  }
  const filenameRes =
    typeof ctx.ui?.input === "function"
      ? await promptOptionalLineInput(ctx, `Skill filename (default: ${DEFAULT_SKILL_FILENAME})`, {
          placeholder: DEFAULT_SKILL_FILENAME,
          signal: opSignal,
          fieldName: "filename",
        })
      : { cancelled: false as const, value: undefined };
  if (filenameRes.cancelled) return;
  const filename = filenameRes.value ?? DEFAULT_SKILL_FILENAME;

  const content = await promptTextContent(ctx, `Content for ${filename}`, "", opSignal);
  if (content === undefined || opSignal.aborted) return;

  const noteRes =
    typeof ctx.ui?.input === "function"
      ? await promptOptionalLineInput(ctx, "Change note (optional)", {
          placeholder: "Initial version",
          signal: opSignal,
          validate: false,
        })
      : { cancelled: false as const, value: undefined };
  if (noteRes.cancelled) return;
  const changeNote = noteRes.value;

  const scope = await promptSkillScope(ctx, opSignal);
  if (!scope || opSignal.aborted) return;

  await runUiMutation({
    spec: manageSkillsMutationSpec,
    input: {
      params: {
        action: "create",
        files: [{ path: filename, content }],
        ...(changeNote ? { changeNote } : {}),
        ...(scope.allSpaces ? { allSpaces: true } : { spaceIds: scope.spaceIds }),
      },
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (result) => {
      if (result.action !== "create") return undefined;
      return `Created skill ${cleanOneLine(result.skill.slug || result.skill.skillId, result.skill.skillId, 50)} (cosmos:skill/${cleanOneLine(result.skill.skillId)}).`;
    },
  });
}

async function runImportSkillsFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Importing Cloud Skills requires an interactive TUI main session.", "warning");
    return;
  }
  const source = await promptRequiredLineInput(ctx, "Repository source to import skills from", {
    placeholder: "owner/repo or URL",
    signal: opSignal,
    fieldName: "source",
  });
  if (source === undefined) return;

  const preview = await previewSkillImport(transport, source, opSignal);
  if (opSignal.aborted) return;
  if (preview.candidates.length === 0) {
    ctx.ui?.notify?.(`No importable skills found in ${cleanOneLine(source, "", 80)}.`, "info");
    return;
  }

  const paths = await pickImportCandidatePaths(
    ctx,
    preview.candidates,
    opSignal,
    preview.commitSha,
  );
  if (!paths || paths.length === 0 || opSignal.aborted) return;

  const scope = await promptSkillScope(ctx, opSignal);
  if (!scope || opSignal.aborted) return;

  await runUiMutation({
    spec: manageSkillsMutationSpec,
    input: {
      params: {
        action: "import",
        source,
        paths,
        ...(scope.allSpaces ? { allSpaces: true } : { spaceIds: scope.spaceIds }),
      },
    },
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: ({ result }) => {
      if (result.action !== "import" || opSignal.aborted) return;
      const importRes = result.result;
      const errorNote =
        importRes.errors.length > 0
          ? ` (${importRes.errors.length} error(s): ${cleanOneLine(importRes.errors.join("; "), "", 160)})`
          : "";
      ctx.ui?.notify?.(
        `Imported ${importRes.skills.length} skill(s) from ${cleanOneLine(source, "", 60)}${errorNote}.`,
        importRes.errors.length > 0 ? "warning" : "info",
      );
    },
  });
}

async function runProposeSkillVersionFlow(
  transport: CosmosTransport,
  detail: CosmosSkillDetail,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Proposing a skill version requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const baseVersion = detail.current ?? latestVersionFrom(detail);
  if (!baseVersion) {
    ctx.ui?.notify?.(
      "Cannot propose a new skill version: no base version snapshot is available.",
      "error",
    );
    return;
  }
  if (baseVersion.files.length !== baseVersion.fileCount) {
    ctx.ui?.notify?.(
      `Cannot propose a new skill version: base snapshot is incomplete (${baseVersion.files.length} of ${baseVersion.fileCount} files loaded).`,
      "error",
    );
    return;
  }
  const filenameRes =
    typeof ctx.ui?.input === "function"
      ? await promptOptionalLineInput(ctx, `Skill filename (default: ${DEFAULT_SKILL_FILENAME})`, {
          placeholder: DEFAULT_SKILL_FILENAME,
          signal: opSignal,
          fieldName: "filename",
        })
      : { cancelled: false as const, value: undefined };
  if (filenameRes.cancelled) return;
  const filename = filenameRes.value ?? DEFAULT_SKILL_FILENAME;

  const existingFile = baseVersion.files.find((f) => f.path === filename);
  const content = await promptTextContent(
    ctx,
    `New content for ${filename}`,
    existingFile?.content ?? "",
    opSignal,
  );
  if (content === undefined || opSignal.aborted) return;

  const noteRes =
    typeof ctx.ui?.input === "function"
      ? await promptOptionalLineInput(ctx, "Change note (optional)", {
          placeholder: "Describe your update",
          signal: opSignal,
          validate: false,
        })
      : { cancelled: false as const, value: undefined };
  if (noteRes.cancelled) return;
  const changeNote = noteRes.value;

  const mergedFiles = baseVersion.files.some((f) => f.path === filename)
    ? baseVersion.files.map((f) =>
        f.path === filename ? { path: filename, content } : { path: f.path, content: f.content },
      )
    : [
        ...baseVersion.files.map((f) => ({ path: f.path, content: f.content })),
        { path: filename, content },
      ];

  await runUiMutation({
    spec: manageSkillsMutationSpec,
    input: {
      params: {
        action: "propose_version",
        skillId: detail.skill.skillId,
        files: mergedFiles,
        ...(changeNote ? { changeNote } : {}),
        ...(detail.skill.resourceVersion !== undefined
          ? { expectedResourceVersion: detail.skill.resourceVersion }
          : {}),
      },
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (result) => {
      if (result.action !== "propose_version") return undefined;
      const verText = result.version ? ` v${result.version.number}` : "";
      return `Proposed new version${verText} for skill ${cleanOneLine(detail.skill.slug || detail.skill.skillId, detail.skill.skillId, 50)}.`;
    },
  });
}

/**
 * Interactive browser for Cloud Skills with create, repository import, and version proposal flows.
 */
export async function browseSkills(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  query?: string,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const transport = await deps.getTransport(ctx, settings);
  const res = await listSkills(transport, {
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
  const items: Array<
    CosmosListItem<{ kind: "create" } | { kind: "import" } | { kind: "skill"; skill: CosmosSkill }>
  > = [
    ...(canMutate
      ? [
          {
            label: "Create skill",
            description: "Author a new Cloud Skill (one-shot approval)",
            value: { kind: "create" as const },
          },
          {
            label: "Import from repo",
            description: "Preview and import skills from a repository",
            value: { kind: "import" as const },
          },
        ]
      : []),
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
    await runCreateSkillFlow(transport, ctx, deps, opSignal);
    return;
  }
  if (picked.kind === "import") {
    await runImportSkillsFlow(transport, ctx, deps, opSignal);
    return;
  }

  const detail = await getSkill(transport, picked.skill.skillId, opSignal);
  if (opSignal.aborted) return;
  const action = await showDetailCard(ctx, {
    title: `Skill: ${cleanOneLine(detail.skill.slug || detail.skill.skillId, detail.skill.skillId, 50)}`,
    lines: formatSkillDetailLines(detail),
    ...(canMutate ? { acceptLabel: "Propose new version" } : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || !canMutate || action !== "accept") return;
  await runProposeSkillVersionFlow(transport, detail, ctx, deps, opSignal);
}

async function runCreateEventSourceFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Creating a Cloud Trigger requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const name = await promptRequiredLineInput(ctx, "Event source name", {
    placeholder: "My trigger",
    signal: opSignal,
    fieldName: "name",
    displayName: true,
  });
  if (name === undefined) return;

  const eventSourceType = await pickFromList(
    ctx,
    "Event Source Type",
    EVENT_SOURCE_TYPES.map((typeKey) => ({ label: typeKey, value: typeKey })),
    { noun: "event source types", signal: opSignal },
  );
  if (!eventSourceType || opSignal.aborted) return;

  const slugRes = await promptOptionalLineInput(ctx, "Slug (optional — leave blank for default)", {
    signal: opSignal,
    fieldName: "slug",
  });
  if (slugRes.cancelled) return;
  const desiredSlug = slugRes.value;

  const rawConfig = await promptTextContent(
    ctx,
    "Event source config JSON (optional — blank for {})",
    "{}",
    opSignal,
  );
  if (rawConfig === undefined || opSignal.aborted) return;
  const parsedConfig = parseJsonObjectInput(rawConfig, "config");
  if (!parsedConfig.ok) {
    ctx.ui?.notify?.(parsedConfig.error, "warning");
    return;
  }

  await runUiMutation({
    spec: manageTriggersMutationSpec,
    input: {
      params: {
        action: "create_event_source",
        name,
        eventSourceType,
        ...(desiredSlug ? { desiredSlug } : {}),
        config: parsedConfig.value,
      },
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (result) => {
      if (result.action !== "create_event_source") return undefined;
      const created = result.eventSource;
      return `Created event source ${cleanOneLine(created.name, created.eventSourceId, 50)} (cosmos:trigger/${cleanOneLine(created.eventSourceId)}).`;
    },
  });
}

async function submitEventSourcePatch(
  transport: CosmosTransport,
  detail: CosmosEventSource,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  changes: {
    readonly name?: string;
    readonly active?: boolean;
    readonly configPatch?: Record<string, unknown>;
  },
): Promise<void> {
  if (detail.resourceVersion === undefined) {
    ctx.ui?.notify?.(
      "Cannot update this event source because resourceVersion is missing.",
      "warning",
    );
    return;
  }
  if (
    changes.name === undefined &&
    changes.active === undefined &&
    changes.configPatch === undefined
  ) {
    ctx.ui?.notify?.("No trigger changes to apply.", "info");
    return;
  }
  await runUiMutation({
    spec: manageTriggersMutationSpec,
    input: {
      params: {
        action: "patch_event_source",
        eventSourceId: detail.eventSourceId,
        expectedResourceVersion: detail.resourceVersion,
        ...(changes.name !== undefined ? { name: changes.name } : {}),
        ...(changes.active !== undefined ? { active: changes.active } : {}),
        ...(changes.configPatch !== undefined ? { configPatch: changes.configPatch } : {}),
      },
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (result) => {
      if (result.action !== "patch_event_source") return undefined;
      const updated = result.eventSource;
      return `Updated event source ${cleanOneLine(updated.name, updated.eventSourceId, 50)} [${formatEventSourceActiveLabel(updated.active)}] (v${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}).`;
    },
  });
}

async function runToggleEventSourceActiveFlow(
  transport: CosmosTransport,
  detail: CosmosEventSource,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Updating a Cloud Trigger requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  if (detail.resourceVersion === undefined) {
    ctx.ui?.notify?.(
      "Cannot update this event source because resourceVersion is missing.",
      "warning",
    );
    return;
  }
  let nextActive: boolean;
  if (detail.active === undefined) {
    const chosen = await pickFromList(
      ctx,
      "Current active state is unknown — choose target state",
      [
        { label: "Enable (active)", value: true as const },
        { label: "Disable (inactive)", value: false as const },
      ],
      { noun: "states", signal: opSignal },
    );
    if (chosen === undefined || opSignal.aborted) return;
    nextActive = chosen;
  } else {
    nextActive = !detail.active;
  }
  await submitEventSourcePatch(transport, detail, ctx, deps, opSignal, { active: nextActive });
}

async function runEditEventSourceFlow(
  transport: CosmosTransport,
  detail: CosmosEventSource,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Updating a Cloud Trigger requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  if (detail.resourceVersion === undefined) {
    ctx.ui?.notify?.(
      "Cannot update this event source because resourceVersion is missing.",
      "warning",
    );
    return;
  }
  let nextName: string | undefined;
  let nextActive: boolean | undefined;
  let configPatch: Record<string, unknown> | undefined;

  if (typeof ctx.ui?.input === "function") {
    const nameRes = await promptOptionalLineInput(
      ctx,
      `New name (blank keeps "${cleanOneLine(detail.name, detail.eventSourceId, 40)}")`,
      { signal: opSignal, fieldName: "name", displayName: true },
    );
    if (nameRes.cancelled) return;
    if (nameRes.value && nameRes.value !== detail.name) nextName = nameRes.value;
  }

  const activeOptions: Array<CosmosListItem<"keep" | "on" | "off">> = [
    ...(detail.active !== undefined
      ? [
          {
            label: `Keep current (${formatEventSourceActiveLabel(detail.active)})`,
            value: "keep" as const,
          },
        ]
      : []),
    { label: "Enable (active)", value: "on" as const },
    { label: "Disable (inactive)", value: "off" as const },
  ];
  const activeChoice = await pickFromList(
    ctx,
    detail.active === undefined
      ? "Current active state is unknown — choose target state"
      : "Active state",
    activeOptions,
    { noun: "states", signal: opSignal },
  );
  if (!activeChoice || opSignal.aborted) return;
  if (activeChoice === "on" && detail.active !== true) nextActive = true;
  if (activeChoice === "off" && detail.active !== false) nextActive = false;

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
  await submitEventSourcePatch(transport, detail, ctx, deps, opSignal, {
    ...(nextName !== undefined ? { name: nextName } : {}),
    ...(nextActive !== undefined ? { active: nextActive } : {}),
    ...(configPatch !== undefined ? { configPatch } : {}),
  });
}

async function runDeleteEventSourceFlow(
  transport: CosmosTransport,
  detail: CosmosEventSource,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Deleting a Cloud Trigger requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: { params: { resourceType: "event_source", id: detail.eventSourceId } },
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: ({ result }) => {
      if (opSignal.aborted) return;
      const status = result.payload.outcome;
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
    },
  });
}

/**
 * Interactive browser for Cloud Triggers (Event Sources) with create, toggle/edit, and delete flows.
 * Mutating actions are gated on `isInteractiveTuiMainSession(ctx)`.
 */
export async function browseTriggers(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const res = await listEventSources(transport, opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Triggers are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<
    CosmosListItem<{ kind: "create" } | { kind: "source"; source: CosmosEventSource }>
  > = [
    ...(canMutate
      ? [
          {
            label: "Create event source",
            description: "Create a new Cloud Trigger (one-shot approval)",
            value: { kind: "create" as const },
          },
        ]
      : []),
    ...res.eventSources.map((source) => ({
      label: `${cleanOneLine(source.name || source.eventSourceId, source.eventSourceId, 50)} [${formatEventSourceActiveLabel(source.active)}]`,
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
    await runCreateEventSourceFlow(transport, ctx, deps, opSignal);
    return;
  }

  const detail = await getEventSource(transport, picked.source.eventSourceId, opSignal);
  if (opSignal.aborted) return;
  const action = await showDetailCard(ctx, {
    title: `Trigger: ${cleanOneLine(detail.name || detail.eventSourceId, detail.eventSourceId, 50)}`,
    lines: formatEventSourceDetailLines(detail),
    ...(canMutate
      ? {
          acceptLabel:
            detail.active === undefined
              ? "Set active state"
              : detail.active
                ? "Disable trigger"
                : "Enable trigger",
          extraActions: [
            { label: "Edit trigger", value: "edit" },
            { label: "Delete event source", value: "delete" },
          ],
        }
      : {}),
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || !canMutate || action === "back") return;
  if (action === "accept") {
    await runToggleEventSourceActiveFlow(transport, detail, ctx, deps, opSignal);
    return;
  }
  if (action === "edit") {
    await runEditEventSourceFlow(transport, detail, ctx, deps, opSignal);
    return;
  }
  if (action === "delete") {
    await runDeleteEventSourceFlow(transport, detail, ctx, deps, opSignal);
  }
}

/**
 * Interactive read-only browser for recent Cloud Events with secret-redacted payload detail cards.
 */
export async function browseEvents(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  source?: string,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const res = await listEvents(transport, {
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

const MAX_WEBHOOK_SECRET_BYTES = 16 * 1024;
const MAX_SLACK_CHANNEL_PAGES = 20;
const NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;

function parseCapturedHeadersText(
  raw: string,
): { ok: true; headers: string[] } | { ok: false; error: string } {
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
  | {
      readonly ok: true;
      readonly secret: string;
      readonly byteCount: number;
      readonly resolvedPath: string;
    }
  | { readonly ok: false; readonly reason: string };

// Reads a bounded UTF-8 secret file relative to ctx.cwd, strips one trailing newline, and rejects redaction markers.
async function readSecretFromFile(
  filePath: string,
  ctx: CosmosCommandContextLike,
  signal: AbortSignal,
): Promise<SecretFileReadResult> {
  let text: string;
  let resolvedPath: string;
  try {
    const fileRes = await readBoundedUtf8File(filePath, MAX_WEBHOOK_SECRET_BYTES, ctx, signal);
    text = fileRes.text;
    resolvedPath = fileRes.resolvedPath;
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : "Failed to read secret file.",
    };
  }
  const secret = text.replace(/\r?\n$/, "");
  const trimmed = secret.trim();
  if (trimmed.length === 0) {
    return { ok: false, reason: "Secret file is empty after stripping trailing newline." };
  }
  if (trimmed === REDACTED_VALUE || REDACTION_MARKER_RE.test(trimmed)) {
    return {
      ok: false,
      reason: "Rejected placeholder secret value (cannot store redaction marker).",
    };
  }
  return { ok: true, secret, byteCount: Buffer.byteLength(text, "utf8"), resolvedPath };
}

// --- Workflows ---

function formatWorkflowDetailLines(workflow: CosmosWorkflow): string[] {
  const lines = formatWorkflowBaseLines(workflow);
  if (workflow.eventFilter && Object.keys(workflow.eventFilter).length > 0) {
    const filterJson = JSON.stringify(
      redactCosmosSecretObject(workflow.eventFilter, MAX_REDACT_DEPTH, isRedactedOutputKey),
      null,
      2,
    );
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
    lines.push(
      "",
      "Initial Instructions:",
      neutralizeUntrustedMarkers(workflow.initialInstructions),
    );
  } else {
    lines.push("Initial Instructions: none");
  }
  return lines;
}

interface OptionalWorkflowInputs {
  readonly description?: string;
  readonly initialInstructions?: string;
  readonly eventFilter?: Record<string, unknown>;
  readonly perMinuteCreateAgentLimit?: number;
}

async function collectOptionalWorkflowInputs(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<OptionalWorkflowInputs | undefined> {
  if (typeof ctx.ui?.input !== "function") return undefined;
  const rawDescription = await promptSingleLineInput(ctx, "Description (optional)", {
    signal: opSignal,
  });
  if (rawDescription === undefined || opSignal.aborted) return undefined;
  const description = rawDescription.length > 0 ? rawDescription : undefined;

  let initialInstructions: string | undefined;
  let eventFilter: Record<string, unknown> | undefined;
  if (typeof ctx.ui?.editor === "function") {
    const instrRes = await promptStructuredEditor(
      ctx,
      "Initial instructions (optional — leave blank to omit)",
      "",
      opSignal,
      { promptStyle: true },
    );
    if (instrRes.kind === "cancelled") return undefined;
    if (instrRes.kind === "value") initialInstructions = instrRes.value;

    const filterRes = await promptStructuredEditor(
      ctx,
      "Event filter JSON (optional — leave blank for none)",
      "",
      opSignal,
    );
    if (filterRes.kind === "cancelled") return undefined;
    if (filterRes.kind === "value") {
      const parsed = parseJsonObjectInput(filterRes.value, "eventFilter");
      if (!parsed.ok) {
        ctx.ui?.notify?.(parsed.error, "warning");
        return undefined;
      }
      if (Object.keys(parsed.value).length > 0) eventFilter = parsed.value;
    }
  } else {
    ctx.ui?.notify?.(
      "ctx.ui.editor is unavailable; skipping optional initial instructions.",
      "info",
    );
    ctx.ui?.notify?.("ctx.ui.editor is unavailable; skipping optional event filter JSON.", "info");
  }

  const rawRateLimit = await promptSingleLineInput(
    ctx,
    "Per-minute create agent limit (optional non-negative integer; 0 clears limit; blank omits)",
    { signal: opSignal },
  );
  if (rawRateLimit === undefined || opSignal.aborted) return undefined;
  let perMinuteCreateAgentLimit: number | undefined;
  if (rawRateLimit.trim().length > 0) {
    const parsedLimit = parseNonNegativeIntInput(rawRateLimit);
    if (parsedLimit === undefined) {
      ctx.ui?.notify?.(
        "Rate limit must be a non-negative safe integer (0 clears limit).",
        "warning",
      );
      return undefined;
    }
    perMinuteCreateAgentLimit = parsedLimit;
  }
  return { description, initialInstructions, eventFilter, perMinuteCreateAgentLimit };
}

/**
 * Interactively creates a Cloud Workflow via guarded one-shot approval.
 * Requires `isInteractiveTuiMainSession(ctx)` and `ctx.ui.input`.
 */
export async function runCreateWorkflowFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWorkflow | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Creating a Cloud Workflow requires an interactive TUI main session.",
      "warning",
    );
    return undefined;
  }
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Creating a Cloud Workflow requires interactive input support.", "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return undefined;

  const eventSourceId = await promptRequiredLineInput(ctx, "Event Source ID", {
    placeholder: "event-source-id",
    signal: opSignal,
    fieldName: "eventSourceId",
    id: true,
  });
  if (eventSourceId === undefined) return undefined;
  const name = await promptRequiredLineInput(ctx, "Workflow name", {
    placeholder: "My workflow",
    signal: opSignal,
    fieldName: "name",
    displayName: true,
  });
  if (name === undefined) return undefined;
  const expertId = await promptRequiredLineInput(ctx, "Expert ID", {
    placeholder: "expert-id",
    signal: opSignal,
    fieldName: "expertId",
    id: true,
  });
  if (expertId === undefined) return undefined;

  const enabled = await pickFromList(
    ctx,
    "Workflow Enabled State",
    [
      { label: "Enabled", description: "Start running on matching events", value: true },
      { label: "Disabled", description: "Create paused until enabled", value: false },
    ],
    { noun: "states", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (enabled === undefined || opSignal.aborted) return undefined;
  const optional = await collectOptionalWorkflowInputs(ctx, opSignal);
  if (!optional || opSignal.aborted) return undefined;

  const outcome = await runUiMutation({
    spec: manageTriggersMutationSpec,
    input: {
      params: {
        action: "create_workflow",
        eventSourceId,
        name,
        expertId,
        enabled,
        ...(optional.description !== undefined ? { description: optional.description } : {}),
        ...(optional.initialInstructions !== undefined
          ? { initialInstructions: optional.initialInstructions }
          : {}),
        ...(optional.eventFilter !== undefined ? { eventFilter: optional.eventFilter } : {}),
        ...(optional.perMinuteCreateAgentLimit !== undefined
          ? { perMinuteCreateAgentLimit: optional.perMinuteCreateAgentLimit }
          : {}),
      },
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (result) => {
      if (result.action !== "create_workflow") return undefined;
      const created = result.workflow;
      return `Created workflow ${cleanOneLine(created.name || created.workflowId, created.workflowId, 50)} (id:${cleanOneLine(created.workflowId)}).`;
    },
  });
  return outcome.executed && outcome.result.action === "create_workflow"
    ? outcome.result.workflow
    : undefined;
}

interface WorkflowEditDraft {
  name?: string;
  enabled?: boolean;
  initialInstructions?: string;
  overrideAutoCleanup?: boolean;
  actorUserId?: string;
  rateLimit?: number;
}

type WorkflowEditChoice =
  | "name"
  | "enabled"
  | "instructions"
  | "override_cleanup"
  | "actor_user_id"
  | "rate_limit"
  | "apply"
  | "cancel";

function buildWorkflowEditItems(
  workflow: CosmosWorkflow,
  draft: WorkflowEditDraft,
): Array<CosmosListItem<WorkflowEditChoice>> {
  const stagedCount = Object.values(draft).filter((v) => v !== undefined).length;
  const cleanupLabel =
    draft.overrideAutoCleanup !== undefined
      ? String(draft.overrideAutoCleanup)
      : workflow.overrideAutoCleanupOnIdle !== undefined
        ? String(workflow.overrideAutoCleanupOnIdle)
        : "default";
  return [
    { label: `Name (${cleanOneLine(draft.name ?? workflow.name, "-", 40)})`, value: "name" },
    { label: `Enabled (${(draft.enabled ?? workflow.enabled) ? "yes" : "no"})`, value: "enabled" },
    {
      label: `Initial Instructions${draft.initialInstructions !== undefined ? " (edited)" : ""}`,
      description: "Opens ctx.ui.editor with current instructions prefilled",
      value: "instructions",
    },
    { label: `Override Auto-Cleanup (${cleanupLabel})`, value: "override_cleanup" },
    {
      label: `Actor User ID (${cleanOneLine(draft.actorUserId ?? workflow.actorUserId, "-", 40)})`,
      value: "actor_user_id",
    },
    {
      label: `Rate Limit (${draft.rateLimit ?? workflow.perMinuteCreateAgentLimit ?? "default"})`,
      value: "rate_limit",
    },
    ...(stagedCount > 0
      ? [{ label: `Apply ${stagedCount} staged change(s)`, value: "apply" as const }]
      : []),
    { label: "Cancel", value: "cancel" },
  ];
}

async function applyWorkflowEditChoice(
  ctx: CosmosCommandContextLike,
  workflow: CosmosWorkflow,
  validId: string,
  draft: WorkflowEditDraft,
  choice: Exclude<WorkflowEditChoice, "apply" | "cancel">,
  opSignal: AbortSignal,
): Promise<boolean> {
  if (choice === "enabled") {
    const picked = await pickFromList(
      ctx,
      "Workflow Enabled State",
      [
        { label: `Keep current (${workflow.enabled ? "yes" : "no"})`, value: "keep" as const },
        { label: "Enable", value: "on" as const },
        { label: "Disable", value: "off" as const },
      ],
      { noun: "states", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || opSignal.aborted) return false;
    draft.enabled =
      picked === "keep"
        ? undefined
        : (picked === "on") !== workflow.enabled
          ? picked === "on"
          : undefined;
    return true;
  }
  if (choice === "instructions") {
    const edited = await promptStructuredEditor(
      ctx,
      "Initial instructions (unchanged = no-op)",
      draft.initialInstructions ?? workflow.initialInstructions ?? "",
      opSignal,
    );
    if (edited.kind === "cancelled" || opSignal.aborted) return false;
    if (edited.kind === "value") {
      draft.initialInstructions =
        edited.value !== (workflow.initialInstructions ?? "") ? edited.value : undefined;
    }
    return true;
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
      { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || opSignal.aborted) return false;
    if (picked === "keep") {
      draft.overrideAutoCleanup = undefined;
    } else {
      const nextVal = picked === "true";
      draft.overrideAutoCleanup =
        nextVal !== workflow.overrideAutoCleanupOnIdle ? nextVal : undefined;
    }
    return true;
  }
  return applyWorkflowTextEditChoice(ctx, workflow, validId, draft, choice, opSignal);
}

async function applyWorkflowTextEditChoice(
  ctx: CosmosCommandContextLike,
  workflow: CosmosWorkflow,
  validId: string,
  draft: WorkflowEditDraft,
  choice: "name" | "actor_user_id" | "rate_limit",
  opSignal: AbortSignal,
): Promise<boolean> {
  if (typeof ctx.ui?.input !== "function") {
    const noun =
      choice === "name" ? "name" : choice === "actor_user_id" ? "Actor User ID" : "rate limit";
    ctx.ui?.notify?.(`Editing ${noun} requires interactive input support.`, "warning");
    return true;
  }
  const prompt =
    choice === "name"
      ? `New name (blank keeps "${cleanOneLine(workflow.name, validId, 40)}")`
      : choice === "actor_user_id"
        ? "Actor User ID (blank keeps current)"
        : "Per-minute create agent limit (non-negative integer; 0 clears limit; blank keeps current)";
  const raw = await promptSingleLineInput(ctx, prompt, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return false;
  if (raw.length === 0) return true;
  if (choice === "rate_limit") {
    const parsed = parseNonNegativeIntInput(raw);
    if (parsed === undefined) {
      ctx.ui?.notify?.(
        "Rate limit must be a non-negative safe integer (0 clears limit).",
        "warning",
      );
      return true;
    }
    draft.rateLimit = parsed !== workflow.perMinuteCreateAgentLimit ? parsed : undefined;
    return true;
  }
  try {
    if (choice === "name") {
      const candidate = validateSingleLineInput(raw, "name", { required: true, displayName: true });
      draft.name = candidate && candidate !== workflow.name ? candidate : undefined;
    } else {
      const candidate = validateRequiredId(raw, "actorUserId");
      draft.actorUserId = candidate !== workflow.actorUserId ? candidate : undefined;
    }
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
  }
  return true;
}

/**
 * Fetches fresh workflow state, stages edits, and updates with optimistic locking and one-shot approval.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runEditWorkflowFlow(
  workflowId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWorkflow | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Editing a Cloud Workflow requires an interactive TUI main session.",
      "warning",
    );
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
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return undefined;
  const workflow = await getWorkflow(transport, validId, opSignal);
  if (opSignal.aborted) return undefined;
  if (workflow.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot edit workflow because resourceVersion is missing.", "warning");
    return undefined;
  }
  const expectedVersion = workflow.resourceVersion;
  const draft: WorkflowEditDraft = {};
  for (;;) {
    const choice = await pickFromList<WorkflowEditChoice>(
      ctx,
      `Edit Workflow: ${cleanOneLine(workflow.name || validId, validId, 40)} (v${expectedVersion})`,
      buildWorkflowEditItems(workflow, draft),
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!choice || choice === "cancel" || opSignal.aborted) return undefined;
    if (choice === "apply") break;
    const keepGoing = await applyWorkflowEditChoice(
      ctx,
      workflow,
      validId,
      draft,
      choice,
      opSignal,
    );
    if (!keepGoing) return undefined;
  }
  if (Object.values(draft).every((v) => v === undefined)) {
    ctx.ui?.notify?.("No workflow changes to apply.", "info");
    return undefined;
  }
  const outcome = await runUiMutation({
    spec: manageTriggersMutationSpec,
    input: {
      params: {
        action: "update_workflow",
        workflowId: validId,
        expectedResourceVersion: expectedVersion,
        ...(draft.name !== undefined ? { name: draft.name } : {}),
        ...(draft.enabled !== undefined ? { enabled: draft.enabled } : {}),
        ...(draft.overrideAutoCleanup !== undefined
          ? { overrideAutoCleanupOnIdle: draft.overrideAutoCleanup }
          : {}),
        ...(draft.initialInstructions !== undefined
          ? { initialInstructions: draft.initialInstructions }
          : {}),
        ...(draft.actorUserId !== undefined ? { actorUserId: draft.actorUserId } : {}),
        ...(draft.rateLimit !== undefined ? { perMinuteCreateAgentLimit: draft.rateLimit } : {}),
      },
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (result) => {
      if (result.action !== "update_workflow") return undefined;
      const updated = result.workflow;
      return `Updated workflow ${cleanOneLine(updated.name || validId, validId, 50)} (v${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}).`;
    },
  });
  return outcome.executed && outcome.result.action === "update_workflow"
    ? outcome.result.workflow
    : undefined;
}

/**
 * Deletes a Cloud Workflow with optimistic concurrency, destructive approval, and 3-list outcome reporting.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runDeleteWorkflowFlow(
  workflowId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<Record<string, unknown> | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Deleting a Cloud Workflow requires an interactive TUI main session.",
      "warning",
    );
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(workflowId, "workflowId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const outcome = await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: { params: { resourceType: "workflow", id: validId } },
    deps,
    ctx,
    opSignal,
    presentResult: ({ result }) => {
      if (opSignal.aborted) return;
      const payload = result.payload;
      const fmtList = (raw: unknown): string =>
        Array.isArray(raw) && raw.length > 0
          ? raw.map((id) => cleanOneLine(String(id))).join(", ")
          : "none";
      const deletedList = fmtList(payload.deletedWorkflowIds);
      const failedList = fmtList(payload.failedWorkflowIds);
      const notFoundList = fmtList(payload.notFoundWorkflowIds);
      const summary = `Workflow delete result — deleted: [${deletedList}], failed: [${failedList}], not found: [${notFoundList}].`;
      const outcomeStatus = payload.outcome;
      const level =
        outcomeStatus === "deleted" ? "info" : outcomeStatus === "failed" ? "error" : "warning";
      ctx.ui?.notify?.(summary, level);
    },
  });
  return outcome.executed ? outcome.result.payload : undefined;
}

/**
 * Interactive browser for Cloud Workflows (items first, create entry at bottom).
 * Mutating actions are gated on `isInteractiveTuiMainSession(ctx)`.
 */
export async function browseWorkflows(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  const res = await listWorkflows(transport, { signal: opSignal });
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Workflows are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<
    CosmosListItem<{ kind: "workflow"; workflow: CosmosWorkflow } | { kind: "create" }>
  > = [
    ...res.workflows.map((workflow) => ({
      label: `${cleanOneLine(workflow.name || workflow.workflowId, workflow.workflowId, 50)} [${workflow.enabled ? "enabled" : "disabled"}]`,
      description: `src:${cleanOneLine(workflow.eventSourceId, "-")} · exp:${cleanOneLine(workflow.expertId, "-")} · id:${cleanOneLine(workflow.workflowId)}`,
      searchText: `${workflow.workflowId} ${workflow.slug ?? ""} ${workflow.name} ${workflow.eventSourceId} ${workflow.expertId}`,
      value: { kind: "workflow" as const, workflow },
    })),
    ...(canMutate
      ? [
          {
            label: "Create new workflow",
            description: "Create a new Cloud Workflow (one-shot approval)",
            value: { kind: "create" as const },
          },
        ]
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

  const detail = await getWorkflow(transport, picked.workflow.workflowId, opSignal);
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
    lines.push(
      `Captured Headers: ${webhook.capturedHeaders.map((h) => cleanOneLine(h, "")).join(", ")}`,
    );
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

function formatWebhookSetupLines(
  webhookId: string,
  setup: CosmosWebhookSetupInstructions,
): string[] {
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

/**
 * Displays webhook setup instructions with secret fields redacted, clipped to `MAX_TRANSCRIPT_TOTAL_CHARS`.
 */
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
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  const setup = await getWebhookSetupInstructions(transport, {
    webhookId: validId,
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  await showDetailCard(ctx, {
    title: `Webhook Setup: ${cleanOneLine(validId, validId, 50)}`,
    lines: formatWebhookSetupLines(validId, setup),
    backLabel: "Back",
    signal: opSignal,
  });
}

async function presentCreatedWebhookResult(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  webhookType: CreatableCosmosWebhookType,
  res: {
    readonly webhook?: CosmosWebhook;
    readonly secret: string;
    readonly url: string;
    readonly setupInstructions?: CosmosWebhookSetupInstructions;
  },
  opSignal: AbortSignal,
): Promise<void> {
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
      ctx.ui?.notify?.(
        createdId.length > 0
          ? `Webhook ${cleanOneLine(createdId)} was created, but its secret could not be displayed (${shown.reason}). Do NOT retry create; delete and recreate it from /cosmos webhooks.`
          : `Webhook was created with a secret, but the secret could not be displayed (${shown.reason}). List webhooks to find and delete it before recreating.`,
        "error",
      );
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
    return;
  }
  if (!opSignal.aborted) {
    ctx.ui?.notify?.(
      `Created webhook ${cleanOneLine(createdWebhook.webhookId)} [${cleanOneLine(createdWebhook.type, webhookType, 40)}].`,
      secretDisplayFailed ? "warning" : "info",
    );
  }
  let setup = res.setupInstructions;
  if (!setup && !opSignal.aborted) {
    try {
      setup = await getWebhookSetupInstructions(transport, {
        webhookId: createdWebhook.webhookId,
        creationContext: { secret: res.secret, webhookUrl: res.url },
        signal: opSignal,
      });
    } catch {
      // Best-effort post-create setup fetch; webhook creation already succeeded.
    }
  }
  if (opSignal.aborted) return;
  if (!setup) {
    ctx.ui?.notify?.(
      "Setup instructions are unavailable. View the webhook via /cosmos webhooks.",
      "warning",
    );
    return;
  }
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
}

/**
 * Creates a Cloud Webhook from `CREATABLE_COSMOS_WEBHOOK_TYPES` and displays any returned secret
 * ephemerally once. Gated on `isInteractiveTuiMainSession(ctx)` and `hasEphemeralSecretDisplay(ctx)`.
 */
export async function runCreateWebhookFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWebhook | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Creating a Cloud Webhook requires an interactive TUI main session.",
      "warning",
    );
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
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return undefined;
  const webhookType = await pickFromList<CreatableCosmosWebhookType>(
    ctx,
    "Webhook Type",
    CREATABLE_COSMOS_WEBHOOK_TYPES.map((typeName) => ({ label: typeName, value: typeName })),
    { noun: "webhook types", signal: opSignal },
  );
  if (!webhookType || opSignal.aborted) return undefined;
  const descRes =
    typeof ctx.ui?.input === "function"
      ? await promptOptionalLineInput(ctx, "Webhook description (optional)", {
          signal: opSignal,
          validate: false,
        })
      : { cancelled: false as const, value: undefined };
  if (descRes.cancelled) return undefined;
  const description = descRes.value;
  let capturedHeaders: string[] = [];
  if (webhookType === "bearer" && typeof ctx.ui?.editor === "function") {
    const hdrRes = await promptStructuredEditor(
      ctx,
      "Captured headers (optional — one header name per line)",
      "",
      opSignal,
    );
    if (hdrRes.kind === "cancelled") return undefined;
    if (hdrRes.kind === "value") {
      const parsed = parseCapturedHeadersText(hdrRes.value);
      if (!parsed.ok) {
        ctx.ui?.notify?.(parsed.error, "warning");
        return undefined;
      }
      capturedHeaders = parsed.headers;
    }
  }
  const outcome = await runUiMutation({
    spec: manageWebhookMutationSpec,
    input: {
      params: {
        action: "create",
        type: webhookType,
        ...(description !== undefined ? { description } : {}),
        ...(capturedHeaders.length > 0 ? { capturedHeaders } : {}),
      },
      canShowSecret: () => hasEphemeralSecretDisplay(ctx),
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    requireEphemeralDisplay: true,
    presentResult: async ({ result }) => {
      if (result.action !== "create") return;
      await presentCreatedWebhookResult(ctx, transport, webhookType, result.result, opSignal);
    },
  });
  return outcome.executed && outcome.result.action === "create"
    ? outcome.result.result.webhook
    : undefined;
}

interface WebhookEditDraft {
  description?: string;
  capturedHeaders?: string[];
}

async function applyWebhookEditChoice(
  ctx: CosmosCommandContextLike,
  webhook: CosmosWebhook,
  draft: WebhookEditDraft,
  choice: "description" | "headers" | "clear_headers",
  opSignal: AbortSignal,
): Promise<boolean> {
  if (choice === "description") {
    const edited = await promptStructuredEditor(
      ctx,
      "Webhook description (unchanged = no-op)",
      draft.description ?? webhook.description ?? "",
      opSignal,
    );
    if (edited.kind === "cancelled" || opSignal.aborted) return false;
    if (edited.kind === "value") {
      draft.description = edited.value !== (webhook.description ?? "") ? edited.value : undefined;
    }
    return true;
  }
  if (choice === "headers") {
    const edited = await promptStructuredEditor(
      ctx,
      "Captured headers (one per line; unchanged = no-op)",
      (draft.capturedHeaders ?? webhook.capturedHeaders).join("\n"),
      opSignal,
    );
    if (edited.kind === "cancelled" || opSignal.aborted) return false;
    if (edited.kind === "value") {
      const parsed = parseCapturedHeadersText(edited.value);
      if (!parsed.ok) {
        ctx.ui?.notify?.(parsed.error, "warning");
        return true;
      }
      const sameAsCurrent =
        parsed.headers.length === webhook.capturedHeaders.length &&
        parsed.headers.every((h, idx) => h === webhook.capturedHeaders[idx]);
      draft.capturedHeaders = sameAsCurrent ? undefined : parsed.headers;
    }
    return true;
  }
  draft.capturedHeaders = webhook.capturedHeaders.length > 0 ? [] : undefined;
  return true;
}

/**
 * Updates webhook description and/or `capturedHeaders` using `ctx.ui.editor` prefills and an explicit clear option.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runUpdateWebhookFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosWebhook | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Updating a Cloud Webhook requires an interactive TUI main session.",
      "warning",
    );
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
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return undefined;
  const webhook = await getWebhook(transport, validId, opSignal);
  if (opSignal.aborted) return undefined;
  const draft: WebhookEditDraft = {};
  for (;;) {
    const stagedCount =
      (draft.description !== undefined ? 1 : 0) + (draft.capturedHeaders !== undefined ? 1 : 0);
    const headerSummary =
      draft.capturedHeaders !== undefined
        ? draft.capturedHeaders.length === 0
          ? "cleared"
          : `${draft.capturedHeaders.length} header(s)`
        : `${webhook.capturedHeaders.length} header(s)`;
    const choice = await pickFromList(
      ctx,
      `Update Webhook: ${cleanOneLine(validId, validId, 40)}`,
      [
        {
          label: `Edit description${draft.description !== undefined ? " (edited)" : ""}`,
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
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!choice || choice === "cancel" || opSignal.aborted) return undefined;
    if (choice === "apply") break;
    if (!(await applyWebhookEditChoice(ctx, webhook, draft, choice, opSignal))) return undefined;
  }
  if (draft.description === undefined && draft.capturedHeaders === undefined) {
    ctx.ui?.notify?.("No webhook changes to apply.", "info");
    return undefined;
  }
  const outcome = await runUiMutation({
    spec: manageWebhookMutationSpec,
    input: {
      params: {
        action: "update",
        webhookId: validId,
        ...(draft.description !== undefined ? { description: draft.description } : {}),
        ...(draft.capturedHeaders !== undefined ? { capturedHeaders: draft.capturedHeaders } : {}),
      },
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: () => `Updated webhook ${cleanOneLine(validId)}.`,
  });
  return outcome.executed && outcome.result.action === "update"
    ? outcome.result.webhook
    : undefined;
}

/**
 * Deletes a Cloud Webhook with destructive approval and reconciles status via `deleteResourceMutationSpec`.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runDeleteWebhookFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<Record<string, unknown> | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Deleting a Cloud Webhook requires an interactive TUI main session.",
      "warning",
    );
    return undefined;
  }
  let validId: string;
  try {
    validId = validateRequiredId(webhookId, "webhookId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const outcome = await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: { params: { resourceType: "webhook", id: validId } },
    deps,
    ctx,
    opSignal,
    presentResult: ({ result }) => {
      if (opSignal.aborted) return;
      const status = result.payload.outcome;
      if (status === "confirmed") {
        ctx.ui?.notify?.(`Deleted webhook ${cleanOneLine(validId)}.`, "info");
      } else if (status === "failed") {
        ctx.ui?.notify?.(`Failed to delete webhook ${cleanOneLine(validId)}.`, "error");
      } else {
        ctx.ui?.notify?.(
          `Webhook deletion unconfirmed for ${cleanOneLine(validId)} (not reported in deleted or failed lists).`,
          "warning",
        );
      }
    },
  });
  return outcome.executed ? outcome.result.payload : undefined;
}

function buildSetWebhookSecretSpec(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  validId: string,
  fromFile: string | undefined,
  secretBox: { value: string | undefined },
): TuiOnlyMutationSpec<void, { readonly webhook: CosmosWebhook }> {
  return {
    channel: "tui-secret",
    actionLabel: "Set Cosmos Webhook Secret",
    prepare: async ({ signal }) => {
      let sourceLabel: string;
      if (fromFile !== undefined) {
        const fileRes = await readSecretFromFile(fromFile, ctx, signal);
        if (!fileRes.ok) return cancelledMutation(fileRes.reason);
        secretBox.value = fileRes.secret;
        sourceLabel = `local file ${fileRes.resolvedPath} (${fileRes.byteCount} bytes)`;
      } else {
        const secretRes = await requestMaskedSecretInput(
          ctx,
          `Webhook secret for ${cleanOneLine(validId, validId, 40)} (masked)`,
          undefined,
          signal,
        );
        if (!secretRes.ok) return cancelledMutation(secretRes.reason);
        const trimmed = secretRes.value.trim();
        if (trimmed === REDACTED_VALUE || REDACTION_MARKER_RE.test(trimmed)) {
          return cancelledMutation(
            "Rejected placeholder secret value (cannot store redaction marker).",
          );
        }
        secretBox.value = secretRes.value;
        sourceLabel = "masked TUI input";
      }
      return preparedMutation({
        prompt: {
          actionLabel: "Set Cosmos Webhook Secret",
          fields: [
            { label: "Webhook ID", value: validId, exact: true },
            { label: "Source", value: sourceLabel, exact: true },
            { label: "Secret", value: MASKED_SECRET_APPROVAL_PLACEHOLDER },
          ],
        },
        ambiguousNote: "the webhook secret update may already have taken effect",
        dispatch: (_freshSettings, signalForDispatch) => {
          const secretToSend = secretBox.value;
          secretBox.value = undefined;
          if (secretToSend === undefined) {
            throw new Error("Secret value was cleared before execution.");
          }
          return setWebhookSecret(transport, {
            webhookId: validId,
            secret: secretToSend,
            signal: signalForDispatch,
          });
        },
      });
    },
  };
}

/**
 * Strict TUI-only webhook secret rotation flow.
 * Collects the secret inside `prepare` (after owner/epoch checks), clears the reference in `finally`,
 * and suppresses raw secret errors. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runSetWebhookSecretFlow(
  webhookId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opts: { fromFile?: string; opSignal?: AbortSignal } = {},
): Promise<CosmosWebhook | undefined> {
  const opSignal = opts.opSignal ?? deps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Setting a webhook secret requires an interactive TUI main session.",
      "warning",
    );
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
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return undefined;
  const secretBox: { value: string | undefined } = { value: undefined };
  const spec = buildSetWebhookSecretSpec(ctx, transport, validId, opts.fromFile, secretBox);
  try {
    const outcome = await runUiMutation({
      spec,
      input: undefined,
      deps,
      ctx,
      transport,
      settings,
      opSignal,
      notifyMessage: () => `Updated secret for webhook ${cleanOneLine(validId)}.`,
    });
    return outcome.executed ? outcome.result.webhook : undefined;
  } finally {
    secretBox.value = undefined;
  }
}

/**
 * Interactive browser for Cloud Webhooks (items first, create entry at bottom) with allowlisted
 * detail views and secret-safe actions gated on `isInteractiveTuiMainSession(ctx)`.
 */
export async function browseWebhooks(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  const res = await listWebhooks(transport, opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Cloud Webhooks are disabled or unavailable on this tenant.", "info");
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<
    CosmosListItem<{ kind: "webhook"; webhook: CosmosWebhook } | { kind: "create" }>
  > = [
    ...res.webhooks.map((webhook) => ({
      label: `${cleanOneLine(webhook.type, "unknown", 32)} [${webhook.active ? "active" : "inactive"}]`,
      description: `${webhook.description ? `${cleanOneLine(webhook.description, "", 60)} · ` : ""}id:${cleanOneLine(webhook.webhookId)}`,
      searchText: `${webhook.webhookId} ${webhook.type} ${webhook.description ?? ""}`,
      value: { kind: "webhook" as const, webhook },
    })),
    ...(canMutate
      ? [
          {
            label: "Create new webhook",
            description: "Create a new Cloud Webhook (one-shot approval)",
            value: { kind: "create" as const },
          },
        ]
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

  const detail = await getWebhook(transport, picked.webhook.webhookId, opSignal);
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
      lines.push(
        `  ${cleanOneLine(detail.label || detail.key, "detail", 80)}: ${neutralizeUntrustedMarkers(detail.value)}`,
      );
    }
  }
  if (integration.actions.length > 0) {
    lines.push("", "Actions:");
    for (const act of integration.actions) {
      const urlNote = act.url ? ` (${cleanOneLine(act.url, "", 200)})` : "";
      lines.push(
        `  ${cleanOneLine(act.label || act.kind, act.kind, 80)} [${cleanOneLine(act.kind, "", 40)}]${urlNote}`,
      );
    }
  }
  return lines;
}

async function presentIntegrationActionResult(
  ctx: CosmosCommandContextLike,
  validIntegrationId: string,
  validKind: string,
  rawUrlToOpen: string,
  rawMessage: string,
  opSignal: AbortSignal,
): Promise<void> {
  const safeUrl =
    rawUrlToOpen.length > 0
      ? validateIntegrationHttpsUrl(
          rawUrlToOpen,
          "url_to_open",
          "/cloud-integrations/invoke-action",
        )
      : "";
  const safeMessage = rawMessage.length > 0 ? neutralizeUntrustedMarkers(rawMessage) : "";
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
    return;
  }
  ctx.ui?.notify?.(
    `Invoked integration action ${cleanOneLine(validKind)} on ${cleanOneLine(validIntegrationId)}.`,
    "info",
  );
}

/**
 * Invokes a server-advertised integration action with guarded approval; never auto-opens a browser.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runInvokeIntegrationActionFlow(
  integrationId: string,
  kind: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opts: { opSignal?: AbortSignal } = {},
): Promise<Record<string, unknown> | undefined> {
  const opSignal = opts.opSignal ?? deps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Invoking an integration action requires an interactive TUI main session.",
      "warning",
    );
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
  if (validKind.toLowerCase() === "disconnect") {
    const outcome = await runUiMutation({
      spec: deleteResourceMutationSpec,
      input: { params: { resourceType: "integration_disconnect", id: validIntegrationId } },
      deps,
      ctx,
      settings,
      opSignal,
      presentResult: async ({ result }) => {
        const url = typeof result.payload.urlToOpen === "string" ? result.payload.urlToOpen : "";
        const msg = typeof result.payload.message === "string" ? result.payload.message : "";
        await presentIntegrationActionResult(
          ctx,
          validIntegrationId,
          validKind,
          url,
          msg,
          opSignal,
        );
      },
    });
    return outcome.executed ? outcome.result.payload : undefined;
  }
  const outcome = await runUiMutation({
    spec: invokeIntegrationMutationSpec,
    input: { params: { integrationId: validIntegrationId, kind: validKind } },
    deps,
    ctx,
    settings,
    opSignal,
    presentResult: async ({ result }) => {
      await presentIntegrationActionResult(
        ctx,
        validIntegrationId,
        validKind,
        result.result.urlToOpen,
        result.result.message,
        opSignal,
      );
    },
  });
  return outcome.executed ? { ...outcome.result.result } : undefined;
}

/**
 * Paginated read-only browser for Slack channels (capped at `MAX_SLACK_CHANNEL_PAGES` pages with
 * cycle-guarded `nextCursor`).
 */
export async function browseSlackChannels(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;

  const channels: CosmosSlackChannel[] = [];
  const seenCursors = new Set<string>();
  let nextCursor = "";
  let pagesLoaded = 0;

  for (;;) {
    if (pagesLoaded < MAX_SLACK_CHANNEL_PAGES) {
      const res = await listSlackChannels(transport, {
        ...(nextCursor.length > 0 ? { cursor: nextCursor } : {}),
        limit: settings.defaultListLimit,
        signal: opSignal,
      });
      if (opSignal.aborted) return;
      pagesLoaded += 1;
      channels.push(...res.channels);
      if (res.error.length > 0) {
        ctx.ui?.notify?.(
          `Slack channel listing error: ${cleanOneLine(res.error, "unknown", 160)}`,
          "warning",
        );
        nextCursor = "";
      } else if (res.nextCursor.length > 0 && seenCursors.has(res.nextCursor)) {
        ctx.ui?.notify?.("Stopped Slack channel pagination: repeated cursor detected.", "warning");
        nextCursor = "";
      } else if (res.nextCursor.length > 0 && pagesLoaded >= MAX_SLACK_CHANNEL_PAGES) {
        ctx.ui?.notify?.(
          `Reached maximum of ${MAX_SLACK_CHANNEL_PAGES} Slack channel pages.`,
          "info",
        );
        nextCursor = "";
      } else {
        nextCursor = res.nextCursor;
        if (nextCursor.length > 0) seenCursors.add(nextCursor);
      }
    }

    const items: Array<
      CosmosListItem<{ kind: "channel"; channel: CosmosSlackChannel } | { kind: "more" }>
    > = [
      ...channels.map((ch) => ({
        label: `#${cleanOneLine(ch.name || ch.id, ch.id, 60)}`,
        description: `${ch.isPrivate ? "private" : "public"} · ${ch.isMember ? "member" : "not member"} · id:${cleanOneLine(ch.id)}`,
        searchText: `${ch.id} ${ch.name}`,
        value: { kind: "channel" as const, channel: ch },
      })),
      ...(nextCursor.length > 0
        ? [
            {
              label: "Load next page",
              description: `Page ${pagesLoaded + 1} of max ${MAX_SLACK_CHANNEL_PAGES}`,
              value: { kind: "more" as const },
            },
          ]
        : []),
    ];
    const picked = await pickFromList(ctx, `Slack Channels (${channels.length})`, items, {
      noun: "Slack channels",
      signal: opSignal,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "more") {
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

/**
 * Interactive browser for Cloud Integrations with redacted details, Slack channel browsing,
 * and action invocation gated on `isInteractiveTuiMainSession(ctx)`.
 */
export async function browseIntegrations(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  const res = await listIntegrations(transport, opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.(
      "Cosmos Cloud Integrations are disabled or unavailable on this tenant.",
      "info",
    );
    return;
  }

  const canMutate = isInteractiveTuiMainSession(ctx);
  const items: Array<
    CosmosListItem<{ kind: "integration"; integration: CosmosIntegration } | { kind: "slack" }>
  > = [
    ...res.integrations.map((integration) => ({
      label: `${cleanOneLine(integration.label || integration.id, integration.id, 50)} [${cleanOneLine(integration.statusLabel || (integration.connected ? "connected" : "disconnected"), "unknown", 24)}]`,
      description: `id:${cleanOneLine(integration.id)}${integration.description ? ` · ${cleanOneLine(integration.description, "", 80)}` : ""}`,
      searchText: `${integration.id} ${integration.label} ${integration.description} ${integration.statusKind} ${integration.statusLabel}`,
      value: { kind: "integration" as const, integration },
    })),
    {
      label: "Browse Slack channels",
      description: "Paginated read-only Slack channel list",
      value: { kind: "slack" as const },
    },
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
  if (
    integration.id.toLowerCase() === "slack" ||
    integration.label.toLowerCase().includes("slack")
  ) {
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
    opSignal,
  });
}
