/**
 * @module cosmos/tools/automation
 * Tool registrations for workflows, webhooks, integrations, skills, and triggers.
 *
 * Layer boundary: acyclic over `client-core`, `client/automation`, `format`,
 * `mutations/automation`, `tools-shared`, `types`, and `ui-core` (ephemeral secret display)
 * (no runtime import of `client.ts`, `tools.ts`, or `ui.ts`).
 */

import { REDACTED_VALUE } from "../client-core.ts";
import {
  getWebhook,
  getWebhookSetupInstructions,
  getWebhookWithSetup,
  getWorkflow,
  listIntegrations,
  listSlackChannels,
  listWebhooks,
  listWorkflows,
  scrubKnownSecret,
} from "../client/automation.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_INTEGRATION_LABEL,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_TRIGGER_HEADER,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  canonicalizeForDisplay,
  cleanOneLine,
  clipTextToBudget,
} from "../format.ts";
import {
  KNOWN_EVENT_SOURCE_TYPES,
  invokeIntegrationMutationSpec,
  manageSkillsMutationSpec,
  manageTriggersMutationSpec,
  manageWebhookMutationSpec,
  validateWebhookType,
  type InvokeIntegrationResult,
  type ManageSkillsResult,
  type ManageTriggersResult,
  type ManageWebhookResult,
} from "../mutations/automation.ts";
import {
  MAX_AGENT_NAME_CHARS,
  MAX_METADATA_FIELD_CHARS,
  SINGLE_LINE_SCHEMA_PATTERN,
  boundedUrl,
  budgetedFramedPayload,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  cleanId,
  cleanMetadata,
  clipName,
  clipNeutralized,
  collectWithinBudget,
  makeErrorResult,
  makeJsonResult,
  neutralizeText,
  parseOptionalLimit,
  readOptionalBoolean,
  renderWithinBudget,
  singleLineIdSchema,
  summarizeEventSource,
  summarizeSkillForAutomation,
  validateOptionalId,
  type BudgetedReadPayload,
  type CosmosMutatingToolPresentArgs,
  type CosmosReadToolHandlerArgs,
  type CosmosToolResult,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import type {
  CosmosIntegration,
  CosmosSkillCheck,
  CosmosSkillVersion,
  CosmosSlackChannel,
  CosmosWebhook,
  CosmosWebhookSetupInstructions,
  CosmosWorkflow,
  ListIntegrationsResult,
  ListSlackChannelsResult,
} from "../types.ts";
import { hasEphemeralSecretDisplay, showEphemeralSecretOnce } from "../ui-core.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const MAX_SLACK_CHANNEL_LIMIT = 200;

// --- Budgeted untrusted summarizers ---

function summarizeWorkflow(wf: CosmosWorkflow, budget: number) {
  const name = clipName(wf.name, MAX_METADATA_FIELD_CHARS);
  const slug = cleanId(wf.slug);
  const actorUserId = cleanId(wf.actorUserId);
  const createdAt = cleanMetadata(wf.createdAt);
  const updatedAt = cleanMetadata(wf.updatedAt);
  const description =
    wf.description !== undefined
      ? clipTextToBudget(neutralizeText(wf.description), budget)
      : undefined;
  const initialInstructions =
    wf.initialInstructions !== undefined
      ? clipTextToBudget(neutralizeText(wf.initialInstructions), budget)
      : undefined;
  const rawFilter =
    wf.eventFilter !== undefined
      ? neutralizeText(JSON.stringify(canonicalizeForDisplay(wf.eventFilter)) ?? "{}")
      : undefined;
  const eventFilter = rawFilter !== undefined ? clipTextToBudget(rawFilter, budget) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
    workflowId: cleanId(wf.workflowId),
    ...(slug !== undefined ? { slug } : {}),
    eventSourceId: cleanId(wf.eventSourceId),
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    enabled: wf.enabled,
    expertId: cleanId(wf.expertId),
    ...(actorUserId !== undefined ? { actorUserId } : {}),
    ...(wf.overrideAutoCleanupOnIdle !== undefined
      ? { overrideAutoCleanupOnIdle: wf.overrideAutoCleanupOnIdle }
      : {}),
    ...(wf.perMinuteCreateAgentLimit !== undefined
      ? { perMinuteCreateAgentLimit: wf.perMinuteCreateAgentLimit }
      : {}),
    ...(wf.resourceVersion !== undefined ? { resourceVersion: wf.resourceVersion } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(initialInstructions !== undefined
      ? {
          initialInstructions: initialInstructions.text,
          ...(initialInstructions.truncated ? { initialInstructionsTruncated: true } : {}),
        }
      : {}),
    ...(eventFilter !== undefined
      ? {
          eventFilter: eventFilter.text,
          ...(eventFilter.truncated ? { eventFilterTruncated: true } : {}),
        }
      : {}),
  };
}

// Strict allowlisted webhook summary — never exposes secret or raw.
function summarizeWebhook(webhook: CosmosWebhook, budget: number) {
  const description =
    webhook.description !== undefined
      ? clipTextToBudget(neutralizeText(webhook.description), budget)
      : undefined;
  const url = webhook.url !== undefined ? boundedUrl(webhook.url) : undefined;
  const userId = cleanId(webhook.userId);
  const tenantId = cleanId(webhook.tenantId);
  const createdAt = cleanMetadata(webhook.createdAt);
  const headers = capArrayByBudget(
    webhook.capturedHeaders.map((h) => cleanMetadata(h) ?? ""),
    budget,
  );
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
    webhookId: cleanId(webhook.webhookId),
    type: webhook.type,
    active: webhook.active,
    ...(url !== undefined ? { url } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(userId !== undefined ? { userId } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    capturedHeaders: headers.items,
    ...(headers.omittedCount > 0 ? { capturedHeadersOmittedCount: headers.omittedCount } : {}),
  };
}

// Redacts secret-marked setup instruction fields defensively even though client pre-redacts them.
function summarizeSetupInstructions(instructions: CosmosWebhookSetupInstructions, budget: number) {
  const steps = collectWithinBudget(instructions.steps, Math.max(2, budget), (step, rem) => {
    const title = cleanMetadata(step.title) ?? "";
    const body = clipTextToBudget(neutralizeText(step.bodyMarkdown), Math.max(0, rem));
    return { title, bodyMarkdown: body.text, ...(body.truncated ? { bodyTruncated: true } : {}) };
  });
  const fields = collectWithinBudget(instructions.fields, Math.max(2, budget), (field, rem) => {
    const label = cleanMetadata(field.label) ?? "";
    if (field.secret || field.valueKind === "secret") {
      return {
        label,
        value: REDACTED_VALUE,
        valueKind: field.valueKind,
        literalValue: REDACTED_VALUE,
        secret: true,
      };
    }
    const value = clipTextToBudget(neutralizeText(field.value), Math.max(0, rem));
    const literalValue = clipTextToBudget(neutralizeText(field.literalValue), Math.max(0, rem));
    return {
      label,
      value: value.text,
      valueKind: field.valueKind,
      literalValue: literalValue.text,
      secret: false,
      ...(value.truncated || literalValue.truncated ? { valueTruncated: true } : {}),
    };
  });
  return {
    secretSource: instructions.secretSource,
    webhookUrl: boundedUrl(instructions.webhookUrl),
    steps: steps.items,
    ...(steps.omittedCount > 0 ? { stepsOmittedCount: steps.omittedCount } : {}),
    fields: fields.items,
    ...(fields.omittedCount > 0 ? { fieldsOmittedCount: fields.omittedCount } : {}),
  };
}

function summarizeIntegration(integration: CosmosIntegration, budget: number) {
  const label = clipName(integration.label, MAX_METADATA_FIELD_CHARS);
  const description = clipTextToBudget(neutralizeText(integration.description), budget);
  const details = collectWithinBudget(integration.details, Math.max(2, budget), (detail, rem) => ({
    key: cleanMetadata(detail.key) ?? "",
    label: cleanMetadata(detail.label) ?? "",
    value: clipTextToBudget(neutralizeText(detail.value), Math.max(0, rem)).text,
  }));
  const actions = collectWithinBudget(integration.actions, Math.max(2, budget), (action) => ({
    kind: cleanMetadata(action.kind) ?? "",
    label: cleanMetadata(action.label) ?? "",
    url: boundedUrl(action.url),
  }));
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
    id: cleanId(integration.id),
    label: label.text,
    ...(label.truncated ? { labelTruncated: true } : {}),
    description: description.text,
    ...(description.truncated ? { descriptionTruncated: true } : {}),
    connected: integration.connected,
    statusKind: cleanMetadata(integration.statusKind) ?? "",
    statusLabel: cleanMetadata(integration.statusLabel) ?? "",
    details: details.items,
    ...(details.omittedCount > 0 ? { detailsOmittedCount: details.omittedCount } : {}),
    actions: actions.items,
    ...(actions.omittedCount > 0 ? { actionsOmittedCount: actions.omittedCount } : {}),
    ...(integration.rejectedActionCount > 0
      ? { rejectedActionCount: integration.rejectedActionCount }
      : {}),
  };
}

function summarizeSlackChannel(channel: CosmosSlackChannel) {
  const name = clipName(channel.name, MAX_METADATA_FIELD_CHARS);
  return {
    id: cleanId(channel.id),
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    isPrivate: channel.isPrivate,
    isMember: channel.isMember,
  };
}

function summarizeSkillCheck(check: CosmosSkillCheck, budget: number) {
  return {
    name: cleanMetadata(check.name) ?? "",
    status: cleanMetadata(check.status) ?? "",
    ...(check.message !== undefined
      ? { message: clipTextToBudget(neutralizeText(check.message), budget).text }
      : {}),
  };
}

function summarizeSkillVersion(version: CosmosSkillVersion | undefined, budget: number) {
  if (!version) return undefined;
  const checks = collectWithinBudget(version.checks, Math.max(2, budget), (c, rem) =>
    summarizeSkillCheck(c, rem),
  );
  const changeNote =
    version.changeNote !== undefined
      ? clipTextToBudget(neutralizeText(version.changeNote), budget)
      : undefined;
  return {
    number: version.number,
    state: version.state,
    ...(changeNote !== undefined
      ? {
          changeNote: changeNote.text,
          ...(changeNote.truncated ? { changeNoteTruncated: true } : {}),
        }
      : {}),
    fileCount: version.fileCount,
    checks: checks.items,
    ...(checks.omittedCount > 0 ? { checksOmittedCount: checks.omittedCount } : {}),
  };
}

// --- Read Tool Handlers ---

async function handleListWorkflows({
  params,
  signal,
  settings,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const workflowId = validateOptionalId(params.workflowId, "workflowId");
  const eventSourceId = validateOptionalId(params.eventSourceId, "eventSourceId");
  const expertId = validateOptionalId(params.expertId, "expertId");
  if (workflowId !== undefined && (eventSourceId !== undefined || expertId !== undefined)) {
    throw new Error("Cannot combine workflowId with eventSourceId or expertId.");
  }
  if (workflowId !== undefined) {
    const workflow = await getWorkflow(transport, workflowId, signal);
    return budgetedItemPayload(
      { untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL },
      "workflow",
      { workflowId: cleanId(workflow.workflowId) },
      (remaining) =>
        renderWithinBudget(remaining, remaining, (budget) => summarizeWorkflow(workflow, budget)),
    );
  }
  const res = await listWorkflows(transport, { eventSourceId, expertId, signal });
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
      ...(res.unavailable ? { unavailable: true } : {}),
    },
    "workflows",
    res.workflows,
    (wf, remaining) =>
      renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
        summarizeWorkflow(wf, budget),
      ),
  );
}

async function handleListWebhooks({
  params,
  signal,
  settings,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const webhookId = validateOptionalId(params.webhookId, "webhookId");
  const includeSetupInstructions = readOptionalBoolean(params, "includeSetupInstructions");
  const rawSetupType = validateOptionalId(params.setupInstructionsType, "setupInstructionsType");
  if (webhookId !== undefined && rawSetupType !== undefined) {
    throw new Error("Cannot combine webhookId with setupInstructionsType.");
  }
  if (rawSetupType !== undefined) {
    if (includeSetupInstructions === false) {
      throw new Error("Cannot set includeSetupInstructions: false with setupInstructionsType.");
    }
    const type = validateWebhookType(rawSetupType, false);
    const setup = await getWebhookSetupInstructions(transport, { type, signal });
    return budgetedItemPayload(
      { untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL, type },
      "setupInstructions",
      { secretSource: setup.secretSource, webhookUrl: boundedUrl(setup.webhookUrl) },
      (remaining) =>
        renderWithinBudget(remaining, remaining, (budget) =>
          summarizeSetupInstructions(setup, budget),
        ),
    );
  }
  if (webhookId !== undefined) {
    if (includeSetupInstructions === true) {
      const { webhook, setupInstructions } = await getWebhookWithSetup(
        transport,
        webhookId,
        signal,
      );
      return budgetedItemPayload(
        { untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL },
        "webhook",
        { webhookId: cleanId(webhook.webhookId) },
        (remaining) =>
          renderWithinBudget(remaining, remaining, (budget) => ({
            ...summarizeWebhook(webhook, Math.floor(budget / 2)),
            setupInstructions: summarizeSetupInstructions(
              setupInstructions,
              Math.floor(budget / 2),
            ),
          })),
      );
    }
    const webhook = await getWebhook(transport, webhookId, signal);
    return budgetedItemPayload(
      { untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL },
      "webhook",
      { webhookId: cleanId(webhook.webhookId) },
      (remaining) =>
        renderWithinBudget(remaining, remaining, (budget) => summarizeWebhook(webhook, budget)),
    );
  }
  if (includeSetupInstructions === true) {
    throw new Error(
      "Specify webhookId or setupInstructionsType when includeSetupInstructions is true.",
    );
  }
  const res = await listWebhooks(transport, signal);
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
      ...(res.unavailable ? { unavailable: true } : {}),
    },
    "webhooks",
    res.webhooks,
    (webhook, remaining) =>
      renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
        summarizeWebhook(webhook, budget),
      ),
  );
}

function buildIntegrationsWithSlackPayload(
  res: ListIntegrationsResult,
  slackRes: ListSlackChannelsResult,
  maxPerBlock: number,
): BudgetedReadPayload {
  const nextCursor = cleanId(slackRes.nextCursor);
  const slackError = clipNeutralized(slackRes.error, MAX_METADATA_FIELD_CHARS);
  return budgetedFramedPayload((maxChars) => {
    const envelope = {
      untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
      ...(res.unavailable ? { unavailable: true } : {}),
    };
    const probe = {
      untrusted: true as const,
      ...envelope,
      integrations: [],
      ...(res.integrations.length > 0
        ? { truncated: true as const, omittedCount: res.integrations.length }
        : {}),
      slackChannels: {
        channels: [],
        nextCursor,
        error: slackError,
        ...(slackRes.channels.length > 0
          ? { truncated: true as const, omittedCount: slackRes.channels.length }
          : {}),
      },
    };
    const overhead = JSON.stringify(probe).length;
    if (overhead > maxChars) {
      return {
        ...envelope,
        integrations: [],
        ...(res.integrations.length > 0
          ? { truncated: true as const, omittedCount: res.integrations.length }
          : {}),
        slackChannels: {
          channels: [],
          nextCursor: "",
          error: "",
          ...(slackRes.channels.length > 0
            ? { truncated: true as const, omittedCount: slackRes.channels.length }
            : {}),
        },
      };
    }
    const sharedBudget = maxChars - overhead + 4;
    const integrationsCollected = collectWithinBudget(
      res.integrations,
      Math.max(2, Math.floor(sharedBudget / 2)),
      (integration, remaining) =>
        renderWithinBudget(maxPerBlock, remaining, (budget) =>
          summarizeIntegration(integration, budget),
        ),
    );
    const slackBudget = Math.max(
      2,
      sharedBudget - JSON.stringify(integrationsCollected.items).length,
    );
    const slackCollected = collectWithinBudget(
      slackRes.channels,
      slackBudget,
      summarizeSlackChannel,
    );
    return {
      ...envelope,
      integrations: integrationsCollected.items,
      ...(integrationsCollected.omittedCount > 0
        ? { truncated: true as const, omittedCount: integrationsCollected.omittedCount }
        : {}),
      slackChannels: {
        channels: slackCollected.items,
        nextCursor,
        error: slackError,
        ...(slackCollected.omittedCount > 0
          ? { truncated: true as const, omittedCount: slackCollected.omittedCount }
          : {}),
      },
    };
  }, MAX_TRANSCRIPT_TOTAL_CHARS);
}

async function handleListIntegrations({
  params,
  signal,
  settings,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const includeSlackChannels = readOptionalBoolean(params, "includeSlackChannels") ?? false;
  const slackCursor = validateOptionalId(params.slackCursor, "slackCursor");
  const slackLimit = parseOptionalLimit(params.slackLimit, "slackLimit", MAX_SLACK_CHANNEL_LIMIT);
  if (!includeSlackChannels && (slackCursor !== undefined || slackLimit !== undefined)) {
    throw new Error("Cannot pass slackCursor or slackLimit unless includeSlackChannels is true.");
  }
  const res = await listIntegrations(transport, signal);
  if (!includeSlackChannels) {
    return budgetedListPayload(
      {
        untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
        ...(res.unavailable ? { unavailable: true } : {}),
      },
      "integrations",
      res.integrations,
      (integration, remaining) =>
        renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
          summarizeIntegration(integration, budget),
        ),
    );
  }
  const slackRes = await listSlackChannels(transport, {
    cursor: slackCursor,
    limit: slackLimit,
    signal,
  });
  return buildIntegrationsWithSlackPayload(res, slackRes, settings.transcriptMaxCharsPerBlock);
}

// --- Mutation Result Presenters ---

function presentManageSkillsResult(result: ManageSkillsResult): CosmosToolResult {
  switch (result.action) {
    case "create":
    case "propose_version":
      return makeJsonResult(
        budgetedItemPayload(
          { untrustedContentLabel: UNTRUSTED_SKILL_HEADER },
          "skill",
          { skillId: cleanId(result.skill.skillId) },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) => ({
              ...summarizeSkillForAutomation(result.skill, Math.floor(budget / 2)),
              ...(result.version
                ? { version: summarizeSkillVersion(result.version, Math.floor(budget / 2)) }
                : {}),
            })),
        ),
      );
    case "preview_import": {
      const { preview } = result;
      return makeJsonResult(
        budgetedListPayload(
          {
            untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
            repo: cleanId(preview.repo),
            ref: cleanMetadata(preview.ref) ?? "",
            commitSha: cleanId(preview.commitSha),
          },
          "candidates",
          preview.candidates,
          (candidate, remaining) =>
            renderWithinBudget(remaining, remaining, (budget) => {
              const desc = clipTextToBudget(neutralizeText(candidate.description), budget);
              const audits = collectWithinBudget(
                candidate.audits,
                Math.max(2, budget),
                summarizeSkillCheck,
              );
              return {
                path: cleanId(candidate.path),
                name: clipName(candidate.name, MAX_METADATA_FIELD_CHARS).text,
                description: desc.text,
                ...(desc.truncated ? { descriptionTruncated: true } : {}),
                fileCount: candidate.fileCount,
                ...(candidate.existingSkillId !== undefined
                  ? { existingSkillId: cleanId(candidate.existingSkillId) }
                  : {}),
                audits: audits.items,
                ...(audits.omittedCount > 0 ? { auditsOmittedCount: audits.omittedCount } : {}),
              };
            }),
        ),
      );
    }
    case "import": {
      const cappedErrors = capArrayByBudget(
        result.result.errors.map((errText) => clipNeutralized(errText, MAX_METADATA_FIELD_CHARS)),
        Math.floor(MAX_TRANSCRIPT_TOTAL_CHARS / 4),
      );
      return makeJsonResult(
        budgetedListPayload(
          {
            untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
            errors: cappedErrors.items,
            ...(cappedErrors.omittedCount > 0
              ? { errorsOmittedCount: cappedErrors.omittedCount }
              : {}),
          },
          "skills",
          result.result.skills,
          (skill, remaining) =>
            renderWithinBudget(remaining, remaining, (budget) =>
              summarizeSkillForAutomation(skill, budget),
            ),
        ),
      );
    }
  }
}

function presentManageTriggersResult(result: ManageTriggersResult): CosmosToolResult {
  switch (result.action) {
    case "create_event_source":
    case "patch_event_source":
      return makeJsonResult(
        budgetedItemPayload(
          { untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER },
          "eventSource",
          { eventSourceId: cleanId(result.eventSource.eventSourceId) },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) =>
              summarizeEventSource(result.eventSource, budget),
            ),
        ),
      );
    case "create_workflow":
    case "update_workflow":
      return makeJsonResult(
        budgetedItemPayload(
          { untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL },
          "workflow",
          { workflowId: cleanId(result.workflow.workflowId) },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) =>
              summarizeWorkflow(result.workflow, budget),
            ),
        ),
      );
  }
}

async function presentManageWebhookResult(
  args: CosmosMutatingToolPresentArgs<unknown, ManageWebhookResult>,
): Promise<CosmosToolResult> {
  const { result, ctx, signal } = args;
  if (result.action === "update") {
    return makeJsonResult(
      budgetedItemPayload(
        { untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL },
        "webhook",
        { webhookId: cleanId(result.webhook.webhookId) },
        (remaining) =>
          renderWithinBudget(remaining, remaining, (budget) =>
            summarizeWebhook(result.webhook, budget),
          ),
      ),
    );
  }
  const created = result.result;
  let modalFailed = false;
  if (created.secret.length > 0) {
    const displayOutcome = await showEphemeralSecretOnce(ctx, {
      title: "Cosmos Webhook Secret",
      label: `Webhook ${cleanOneLine(created.webhook?.webhookId, "new")}`,
      secret: created.secret,
      signal,
    });
    modalFailed = !displayOutcome.shown;
  }
  const scrubbedUrl =
    created.secret.length > 0 ? scrubKnownSecret(created.url, created.secret) : created.url;
  const payload = {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
    webhookId: created.webhook ? cleanId(created.webhook.webhookId) : "",
    secretReturned: created.secret.length > 0,
    secretSource: created.setupInstructions?.secretSource ?? "unknown",
    webhookUrl: boundedUrl(scrubbedUrl),
  };
  if (modalFailed) {
    const message =
      "Webhook was created, but the one-time secret could not be displayed; do NOT retry create; delete and recreate from /cosmos webhooks.";
    ctx.ui?.notify?.(message, "error");
    return { ...makeErrorResult(`${message} ${JSON.stringify(payload)}`), details: payload };
  }
  if (!created.webhook) {
    return {
      ...makeErrorResult(
        `Webhook creation returned a secret without a usable webhook ID; list webhooks before retrying. ${JSON.stringify(payload)}`,
      ),
      details: payload,
    };
  }
  return makeJsonResult(payload);
}

function presentInvokeIntegrationResult(result: InvokeIntegrationResult): CosmosToolResult {
  const base = {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
    integrationId: cleanId(result.integrationId),
    kind: cleanMetadata(result.kind) ?? "",
    urlToOpen: boundedUrl(result.result.urlToOpen),
    message: clipNeutralized(result.result.message, MAX_METADATA_FIELD_CHARS),
  };
  const returnedIntegration = result.result.integration;
  if (!returnedIntegration) return makeJsonResult(base);
  return makeJsonResult(
    budgetedItemPayload(base, "integration", { id: cleanId(returnedIntegration.id) }, (remaining) =>
      renderWithinBudget(remaining, remaining, (budget) =>
        summarizeIntegration(returnedIntegration, budget),
      ),
    ),
  );
}

// --- Parameter Schemas & Registration ---

function buildSkillsParameters<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const id = (description: string) => singleLineIdSchema(Type, description);
  const skillFileSchema = Type.Object(
    {
      path: id("Skill file relative path."),
      content: Type.String({ description: "Skill file content." }),
    },
    { additionalProperties: false },
  );
  return Type.Object(
    {
      action: Type.Union(
        [
          Type.Literal("create"),
          Type.Literal("preview_import"),
          Type.Literal("import"),
          Type.Literal("propose_version"),
        ],
        { description: "Skill operation to perform." },
      ),
      skillId: Type.Optional(id("Target skill ID (propose_version only).")),
      files: Type.Optional(
        Type.Array(skillFileSchema, {
          minItems: 1,
          description: "Skill files (create, propose_version).",
        }),
      ),
      changeNote: Type.Optional(
        Type.String({ description: "Optional change note (create, propose_version)." }),
      ),
      spaceIds: Type.Optional(
        Type.Array(id("Space ID."), {
          description: "Target space IDs (mutually exclusive with allSpaces: true).",
        }),
      ),
      allSpaces: Type.Optional(
        Type.Boolean({
          description: "Expose org-wide across ALL spaces (mutually exclusive with spaceIds).",
        }),
      ),
      source: Type.Optional(id("Repository URL or slug (preview_import, import).")),
      paths: Type.Optional(
        Type.Array(id("Skill path in source repo."), {
          minItems: 1,
          description: "Candidate paths to import (import only).",
        }),
      ),
      expectedResourceVersion: Type.Optional(
        Type.Number({
          minimum: 0,
          description: "Optional optimistic-lock resourceVersion (propose_version only).",
        }),
      ),
    },
    { additionalProperties: false },
  );
}

function buildTriggersParameters<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const id = (description: string) => singleLineIdSchema(Type, description);
  const nameSchema = (description: string) =>
    Type.String({
      minLength: 1,
      maxLength: MAX_AGENT_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description,
    });
  return Type.Object(
    {
      action: Type.Union(
        [
          Type.Literal("create_event_source"),
          Type.Literal("patch_event_source"),
          Type.Literal("create_workflow"),
          Type.Literal("update_workflow"),
        ],
        { description: "Trigger/workflow operation to perform." },
      ),
      eventSourceId: Type.Optional(
        id("Target event source ID (patch_event_source, create_workflow)."),
      ),
      workflowId: Type.Optional(id("Target workflow ID (update_workflow).")),
      expectedResourceVersion: Type.Optional(
        Type.Number({
          minimum: 0,
          description:
            "Required optimistic-lock resourceVersion (patch_event_source, update_workflow).",
        }),
      ),
      name: Type.Optional(nameSchema("Resource display name.")),
      eventSourceType: Type.Optional(
        Type.Union(
          KNOWN_EVENT_SOURCE_TYPES.map((t) => Type.Literal(t)),
          {
            description: "Event source type (create_event_source only).",
          },
        ),
      ),
      desiredSlug: Type.Optional(
        id("Optional desired slug (create_event_source, create_workflow)."),
      ),
      active: Type.Optional(
        Type.Boolean({ description: "Whether event source is active (patch_event_source)." }),
      ),
      config: Type.Optional(
        Type.Object(
          {},
          {
            additionalProperties: true,
            description: "Non-secret event source config object (create_event_source).",
          },
        ),
      ),
      configPatch: Type.Optional(
        Type.Object(
          {},
          {
            additionalProperties: true,
            description: "Non-secret event source config patch (patch_event_source).",
          },
        ),
      ),
      expertId: Type.Optional(id("Bound expert ID (create_workflow).")),
      enabled: Type.Optional(
        Type.Boolean({
          description: "Whether workflow is enabled (default true on create_workflow).",
        }),
      ),
      description: Type.Optional(
        Type.String({ description: "Workflow description (create_workflow)." }),
      ),
      eventFilter: Type.Optional(
        Type.Object(
          {},
          {
            additionalProperties: true,
            description: "Workflow event filter object (create_workflow).",
          },
        ),
      ),
      overrideAutoCleanupOnIdle: Type.Optional(
        Type.Boolean({ description: "Override auto-cleanup on idle." }),
      ),
      initialInstructions: Type.Optional(
        Type.String({ description: "Workflow initial instructions." }),
      ),
      actorUserId: Type.Optional(id("Actor user ID for workflow execution.")),
      perMinuteCreateAgentLimit: Type.Optional(
        Type.Number({
          minimum: 0,
          description: "Non-negative integer rate limit per minute (0 clears limit).",
        }),
      ),
    },
    { additionalProperties: false },
  );
}

function buildWebhookParameters<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const id = (description: string) => singleLineIdSchema(Type, description);
  return Type.Object(
    {
      action: Type.Union([Type.Literal("create"), Type.Literal("update")], {
        description: 'Webhook action ("create" or "update"; "set_secret" is TUI-only).',
      }),
      webhookId: Type.Optional(id("Target webhook ID (update only).")),
      type: Type.Optional(
        id("Creatable webhook type (create only; vanta and pylon are not creatable)."),
      ),
      description: Type.Optional(Type.String({ description: "Webhook description." })),
      capturedHeaders: Type.Optional(
        Type.Array(id("Header name."), { description: "HTTP header names to capture." }),
      ),
    },
    { additionalProperties: false },
  );
}

function registerAutomationReadTools<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosOpsToolsDeps<TSchema, TObject>["registerReadTool"],
): void {
  const id = (description: string) => singleLineIdSchema(Type, description);
  registerReadTool({
    name: "cosmos_list_workflows",
    label: "Cosmos: List Workflows",
    description:
      "List Augment Cosmos automation workflows or fetch a single workflow by workflowId. Returned fields are untrusted remote data.",
    parameters: Type.Object(
      {
        workflowId: Type.Optional(
          id("Fetch a single workflow by ID (cannot combine with filters)."),
        ),
        eventSourceId: Type.Optional(id("Filter workflows by event source ID.")),
        expertId: Type.Optional(id("Filter workflows by bound expert ID.")),
      },
      { additionalProperties: false },
    ),
    handler: handleListWorkflows,
  });
  registerReadTool({
    name: "cosmos_list_webhooks",
    label: "Cosmos: List Webhooks",
    description:
      "List Augment Cosmos webhooks, get a single webhook by webhookId, or fetch redacted setup instructions. Never exposes webhook secrets or raw payloads.",
    parameters: Type.Object(
      {
        webhookId: Type.Optional(id("Fetch a single webhook by ID.")),
        includeSetupInstructions: Type.Optional(
          Type.Boolean({
            description:
              "Include redacted setup instructions (requires webhookId or setupInstructionsType).",
          }),
        ),
        setupInstructionsType: Type.Optional(
          id("Webhook type to fetch redacted setup instructions without an existing webhookId."),
        ),
      },
      { additionalProperties: false },
    ),
    handler: handleListWebhooks,
  });
  registerReadTool({
    name: "cosmos_list_integrations",
    label: "Cosmos: List Integrations",
    description:
      "List Augment Cosmos integrations (redacted details, validated https action URLs) and optionally list Slack channels.",
    parameters: Type.Object(
      {
        includeSlackChannels: Type.Optional(
          Type.Boolean({ description: "Also fetch Slack channels (default false)." }),
        ),
        slackCursor: Type.Optional(id("Pagination cursor for Slack channels.")),
        slackLimit: Type.Optional(
          Type.Number({
            minimum: 1,
            maximum: MAX_SLACK_CHANNEL_LIMIT,
            description: "Max Slack channels (1-200).",
          }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: handleListIntegrations,
  });
}

/** Registers automation read tools and approval-gated skill, trigger, webhook, and integration mutation tools. */
export function registerCosmosAutomationTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  const id = (description: string) => singleLineIdSchema(Type, description);
  registerAutomationReadTools(Type, deps.registerReadTool);

  deps.registerMutatingTool({
    name: "cosmos_manage_skills",
    label: "Cosmos: Manage Skills",
    description: `Create, preview_import, import, or propose_version for Augment Cosmos cloud skills. Requires interactive TUI one-shot approval. ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildSkillsParameters(Type),
    spec: manageSkillsMutationSpec,
    parseInput: ({ params }) => ({ params }),
    presentResult: ({ result }) => presentManageSkillsResult(result),
  });
  deps.registerMutatingTool({
    name: "cosmos_manage_triggers",
    label: "Cosmos: Manage Triggers",
    description: `Create or patch Augment Cosmos event sources (strict non-secret config allowlist) and create or update workflows. Requires interactive TUI one-shot approval. ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildTriggersParameters(Type),
    spec: manageTriggersMutationSpec,
    parseInput: ({ params }) => ({ params }),
    presentResult: ({ result }) => presentManageTriggersResult(result),
  });
  deps.registerMutatingTool({
    name: "cosmos_manage_webhook",
    label: "Cosmos: Manage Webhook",
    description: `Create or update an Augment Cosmos webhook (never sets webhook secrets; use /cosmos webhooks set-secret <id> in the interactive TUI). Create requires interactive ephemeral secret display. ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildWebhookParameters(Type),
    spec: manageWebhookMutationSpec,
    parseInput: ({ params, ctx }) => ({
      params,
      canShowSecret: () => hasEphemeralSecretDisplay(ctx),
    }),
    presentResult: presentManageWebhookResult,
  });
  deps.registerMutatingTool({
    name: "cosmos_invoke_integration",
    label: "Cosmos: Invoke Integration Action",
    description:
      "Invoke an advertised non-disconnect action on an Augment Cosmos integration (never auto-opens a browser). To disconnect, use cosmos_delete_resource with resourceType: 'integration_disconnect'.",
    parameters: Type.Object(
      {
        integrationId: id("Target integration ID."),
        kind: id('Action kind currently advertised by the integration (except "disconnect").'),
      },
      { additionalProperties: false },
    ),
    spec: invokeIntegrationMutationSpec,
    parseInput: ({ params }) => ({ params }),
    presentResult: ({ result }) => presentInvokeIntegrationResult(result),
  });
}
