/**
 * @module cosmos/types/automation
 * Domain and wire types for Augment Cosmos automation: Workflows, Webhooks, and Integrations.
 * Depends only on `./core.ts`.
 */

import type { MaybeUnavailable } from "./core.ts";

// --- Workflows ---

export interface CosmosWorkflow {
  workflowId: string;
  slug?: string;
  eventSourceId: string;
  name: string;
  description?: string;
  enabled: boolean;
  overrideAutoCleanupOnIdle?: boolean;
  initialInstructions?: string;
  actorUserId?: string;
  perMinuteCreateAgentLimit?: number;
  expertId: string;
  eventFilter?: Record<string, unknown>;
  resourceVersion?: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface ListWorkflowsParams {
  eventSourceId?: string;
  expertId?: string;
  signal?: AbortSignal;
}

export type ListWorkflowsResult = MaybeUnavailable<{
  workflows: CosmosWorkflow[];
}>;

export interface CreateWorkflowParams {
  eventSourceId: string;
  name: string;
  expertId: string;
  enabled?: boolean;
  desiredSlug?: string;
  description?: string;
  eventFilter?: Record<string, unknown>;
  overrideAutoCleanupOnIdle?: boolean;
  initialInstructions?: string;
  actorUserId?: string;
  perMinuteCreateAgentLimit?: number;
  signal?: AbortSignal;
}

export interface UpdateWorkflowParams {
  workflowId: string;
  /** Optimistic concurrency guard; update fails if server version has moved. */
  expectedResourceVersion: number;
  name?: string;
  enabled?: boolean;
  overrideAutoCleanupOnIdle?: boolean;
  initialInstructions?: string;
  actorUserId?: string;
  perMinuteCreateAgentLimit?: number;
  signal?: AbortSignal;
}

export interface DeleteWorkflowsParams {
  /** Each entry carries its own `expectedResourceVersion` optimistic concurrency guard. */
  workflows: readonly { workflowId: string; expectedResourceVersion: number }[];
  signal?: AbortSignal;
}

export interface DeleteWorkflowsResult {
  deletedWorkflowIds: string[];
  failedWorkflowIds: string[];
  notFoundWorkflowIds: string[];
}

// --- Webhooks ---

/** Complete 57-entry webhook type catalog (55 creatable; `vanta` and `pylon` excluded). */
export const COSMOS_WEBHOOK_TYPES = [
  { name: "bearer", proto: "WEBHOOK_TYPE_BEARER", numeric: 1, creatable: true },
  { name: "gitlab", proto: "WEBHOOK_TYPE_GITLAB", numeric: 2, creatable: true },
  { name: "jira", proto: "WEBHOOK_TYPE_JIRA", numeric: 3, creatable: true },
  { name: "github", proto: "WEBHOOK_TYPE_GITHUB", numeric: 6, creatable: true },
  { name: "harness-code", proto: "WEBHOOK_TYPE_HARNESS_CODE", numeric: 58, creatable: true },
  {
    name: "harness-pipeline-notification",
    proto: "WEBHOOK_TYPE_HARNESS_PIPELINE_NOTIFICATION",
    numeric: 59,
    creatable: true,
  },
  { name: "stripe", proto: "WEBHOOK_TYPE_STRIPE", numeric: 5, creatable: true },
  { name: "sentry", proto: "WEBHOOK_TYPE_SENTRY", numeric: 9, creatable: true },
  { name: "datadog", proto: "WEBHOOK_TYPE_DATADOG", numeric: 10, creatable: true },
  { name: "buildkite", proto: "WEBHOOK_TYPE_BUILDKITE", numeric: 11, creatable: true },
  { name: "launchdarkly", proto: "WEBHOOK_TYPE_LAUNCHDARKLY", numeric: 12, creatable: true },
  { name: "circleci", proto: "WEBHOOK_TYPE_CIRCLECI", numeric: 13, creatable: true },
  { name: "snyk", proto: "WEBHOOK_TYPE_SNYK", numeric: 14, creatable: true },
  { name: "sonarqube", proto: "WEBHOOK_TYPE_SONARQUBE", numeric: 15, creatable: true },
  { name: "semgrep", proto: "WEBHOOK_TYPE_SEMGREP", numeric: 16, creatable: true },
  { name: "argocd", proto: "WEBHOOK_TYPE_ARGOCD", numeric: 17, creatable: true },
  { name: "terraform-cloud", proto: "WEBHOOK_TYPE_TERRAFORM_CLOUD", numeric: 18, creatable: true },
  { name: "opsgenie", proto: "WEBHOOK_TYPE_OPSGENIE", numeric: 19, creatable: true },
  { name: "pagerduty", proto: "WEBHOOK_TYPE_PAGERDUTY", numeric: 8, creatable: true },
  { name: "azure-devops", proto: "WEBHOOK_TYPE_AZURE_DEVOPS", numeric: 20, creatable: true },
  { name: "bitbucket", proto: "WEBHOOK_TYPE_BITBUCKET", numeric: 21, creatable: true },
  { name: "auth0", proto: "WEBHOOK_TYPE_AUTH0", numeric: 22, creatable: true },
  { name: "okta", proto: "WEBHOOK_TYPE_OKTA", numeric: 23, creatable: true },
  { name: "zendesk", proto: "WEBHOOK_TYPE_ZENDESK", numeric: 24, creatable: true },
  { name: "intercom", proto: "WEBHOOK_TYPE_INTERCOM", numeric: 25, creatable: true },
  { name: "posthog", proto: "WEBHOOK_TYPE_POSTHOG", numeric: 26, creatable: true },
  { name: "resend", proto: "WEBHOOK_TYPE_RESEND", numeric: 27, creatable: true },
  { name: "chargebee", proto: "WEBHOOK_TYPE_CHARGEBEE", numeric: 28, creatable: true },
  { name: "workos", proto: "WEBHOOK_TYPE_WORKOS", numeric: 29, creatable: true },
  { name: "hubspot", proto: "WEBHOOK_TYPE_HUBSPOT", numeric: 30, creatable: true },
  { name: "notion", proto: "WEBHOOK_TYPE_NOTION", numeric: 31, creatable: true },
  { name: "jsm-operations", proto: "WEBHOOK_TYPE_JSM_OPERATIONS", numeric: 32, creatable: true },
  { name: "incident-io", proto: "WEBHOOK_TYPE_INCIDENT_IO", numeric: 33, creatable: true },
  { name: "sendgrid", proto: "WEBHOOK_TYPE_SENDGRID", numeric: 34, creatable: true },
  { name: "mailgun", proto: "WEBHOOK_TYPE_MAILGUN", numeric: 35, creatable: true },
  { name: "twilio", proto: "WEBHOOK_TYPE_TWILIO", numeric: 36, creatable: true },
  { name: "customer-io", proto: "WEBHOOK_TYPE_CUSTOMER_IO", numeric: 37, creatable: true },
  { name: "vanta", proto: "WEBHOOK_TYPE_VANTA", numeric: 38, creatable: false },
  { name: "new-relic", proto: "WEBHOOK_TYPE_NEW_RELIC", numeric: 39, creatable: true },
  { name: "grafana", proto: "WEBHOOK_TYPE_GRAFANA", numeric: 40, creatable: true },
  { name: "jfrog-xray", proto: "WEBHOOK_TYPE_JFROG_XRAY", numeric: 41, creatable: true },
  { name: "vercel", proto: "WEBHOOK_TYPE_VERCEL", numeric: 42, creatable: true },
  { name: "cloudflare", proto: "WEBHOOK_TYPE_CLOUDFLARE", numeric: 43, creatable: true },
  { name: "pulumi", proto: "WEBHOOK_TYPE_PULUMI", numeric: 44, creatable: true },
  { name: "harbor", proto: "WEBHOOK_TYPE_HARBOR", numeric: 45, creatable: true },
  { name: "aws-eventbridge", proto: "WEBHOOK_TYPE_AWS_EVENTBRIDGE", numeric: 46, creatable: true },
  { name: "clerk", proto: "WEBHOOK_TYPE_CLERK", numeric: 47, creatable: true },
  { name: "replicate", proto: "WEBHOOK_TYPE_REPLICATE", numeric: 48, creatable: true },
  { name: "daytona", proto: "WEBHOOK_TYPE_DAYTONA", numeric: 49, creatable: true },
  { name: "netlify", proto: "WEBHOOK_TYPE_NETLIFY", numeric: 50, creatable: true },
  {
    name: "azure-event-grid",
    proto: "WEBHOOK_TYPE_AZURE_EVENT_GRID",
    numeric: 51,
    creatable: true,
  },
  { name: "rootly", proto: "WEBHOOK_TYPE_ROOTLY", numeric: 52, creatable: true },
  { name: "firehydrant", proto: "WEBHOOK_TYPE_FIREHYDRANT", numeric: 53, creatable: true },
  { name: "statuspage", proto: "WEBHOOK_TYPE_STATUSPAGE", numeric: 54, creatable: true },
  { name: "devrev", proto: "WEBHOOK_TYPE_DEVREV", numeric: 55, creatable: true },
  { name: "pylon", proto: "WEBHOOK_TYPE_PYLON", numeric: 56, creatable: false },
  { name: "plain", proto: "WEBHOOK_TYPE_PLAIN", numeric: 57, creatable: true },
] as const;

export type CosmosWebhookTypeEntry = (typeof COSMOS_WEBHOOK_TYPES)[number];
export type CosmosWebhookType = CosmosWebhookTypeEntry["name"] | "unknown";
export type CreatableCosmosWebhookType = Extract<
  CosmosWebhookTypeEntry,
  { readonly creatable: true }
>["name"];

/** Frozen subset of `COSMOS_WEBHOOK_TYPES` permitted for creation (55 entries; excludes `vanta` and `pylon`). */
export const CREATABLE_COSMOS_WEBHOOK_TYPES: readonly CreatableCosmosWebhookType[] = Object.freeze(
  COSMOS_WEBHOOK_TYPES.filter(
    (entry): entry is Extract<CosmosWebhookTypeEntry, { readonly creatable: true }> =>
      entry.creatable,
  ).map((entry) => entry.name),
);

/** Known webhook types only (`"unknown"` omitted at runtime); guard lookups with `Object.hasOwn`. */
export const COSMOS_WEBHOOK_TYPE_TO_PROTO: Readonly<
  Record<Exclude<CosmosWebhookType, "unknown">, string>
> = Object.freeze(
  Object.fromEntries(COSMOS_WEBHOOK_TYPES.map((entry) => [entry.name, entry.proto])) as Record<
    Exclude<CosmosWebhookType, "unknown">,
    string
  >,
);

/** Maps wire proto enum names to normalized webhook types; `WEBHOOK_TYPE_UNSPECIFIED` maps to `"bearer"`. */
export const COSMOS_WEBHOOK_TYPE_FROM_PROTO: Readonly<Record<string, CosmosWebhookType>> =
  Object.freeze({
    WEBHOOK_TYPE_UNSPECIFIED: "bearer",
    ...(Object.fromEntries(
      COSMOS_WEBHOOK_TYPES.map((entry) => [entry.proto, entry.name]),
    ) as Record<string, CosmosWebhookType>),
  });

/** Maps numeric wire webhook type codes to normalized webhook types. */
export const COSMOS_WEBHOOK_TYPE_FROM_NUMERIC: Readonly<Record<number, CosmosWebhookType>> =
  Object.freeze(
    Object.fromEntries(COSMOS_WEBHOOK_TYPES.map((entry) => [entry.numeric, entry.name])) as Record<
      number,
      CosmosWebhookType
    >,
  );

export type CosmosWebhookSecretSource = "augment_generated" | "service_provided" | "unknown";
export type CosmosWebhookSetupFieldValueKind = "webhook_url" | "secret" | "literal" | "unknown";

export interface CosmosWebhookSetupStep {
  title: string;
  bodyMarkdown: string;
}

export interface CosmosWebhookSetupField {
  label: string;
  value: string;
  valueKind: CosmosWebhookSetupFieldValueKind;
  literalValue: string;
  secret: boolean;
}

export interface CosmosWebhookSetupInstructions {
  steps: CosmosWebhookSetupStep[];
  fields: CosmosWebhookSetupField[];
  webhookUrl: string;
  secretSource: CosmosWebhookSecretSource;
}

/** Strict allowlisted webhook projection; never carries `raw` or `secret`. */
export interface CosmosWebhook {
  webhookId: string;
  description?: string;
  url?: string;
  type: CosmosWebhookType;
  active: boolean;
  userId?: string;
  tenantId?: string;
  createdAt?: string;
  capturedHeaders: string[];
}

export type ListWebhooksResult = MaybeUnavailable<{
  webhooks: CosmosWebhook[];
}>;

export interface CreateWebhookParams {
  type: CreatableCosmosWebhookType;
  description?: string;
  capturedHeaders?: readonly string[];
  signal?: AbortSignal;
}

/**
 * Result of creating a webhook.
 * `secret` is returned solely for immediate ephemeral display and scrubbing; `setupInstructions` is pre-redacted.
 * `webhook` is omitted only when a secret was issued without a trustworthy webhook ID.
 */
export interface CreateWebhookResult {
  webhook?: CosmosWebhook;
  url: string;
  secret: string;
  setupInstructions?: CosmosWebhookSetupInstructions;
}

export interface UpdateWebhookParams {
  webhookId: string;
  description?: string;
  capturedHeaders?: readonly string[];
  signal?: AbortSignal;
}

export interface DeleteWebhooksParams {
  webhookIds: readonly string[];
  signal?: AbortSignal;
}

export interface DeleteWebhooksResult {
  deletedWebhookIds: string[];
  failedWebhookIds: string[];
}

export interface SetWebhookSecretParams {
  webhookId: string;
  secret: string;
  signal?: AbortSignal;
}

export interface GetWebhookSetupInstructionsParams {
  webhookId?: string;
  type?: CosmosWebhookType;
  /** Local-only parsing context; never serialized into the request. */
  creationContext?: { secret: string; webhookUrl: string };
  signal?: AbortSignal;
}

// --- Integrations ---

export interface CosmosIntegrationDetail {
  key: string;
  label: string;
  value: string;
}

export interface CosmosIntegrationAction {
  kind: string;
  label: string;
  url: string;
}

export interface CosmosIntegration {
  id: string;
  label: string;
  description: string;
  connected: boolean;
  statusKind: string;
  statusLabel: string;
  details: CosmosIntegrationDetail[];
  actions: CosmosIntegrationAction[];
  rejectedActionCount: number;
}

export type ListIntegrationsResult = MaybeUnavailable<{
  integrations: CosmosIntegration[];
}>;

export interface InvokeIntegrationActionParams {
  integrationId: string;
  kind: string;
  signal?: AbortSignal;
}

export interface InvokeIntegrationActionResult {
  urlToOpen: string;
  message: string;
  integration?: CosmosIntegration;
}

export interface CosmosSlackChannel {
  id: string;
  name: string;
  isPrivate: boolean;
  isMember: boolean;
}

export interface ListSlackChannelsParams {
  cursor?: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface ListSlackChannelsResult {
  channels: CosmosSlackChannel[];
  nextCursor: string;
  error: string;
}
