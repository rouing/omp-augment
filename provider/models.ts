/**
 * @module provider/models
 * Fetches and parses Augment's live `feature_flags.model_info_registry` from `/get-models`,
 * resolving OMP effort levels, token limits, LA-timezone deprecations, and base USD/1M pricing.
 */

import { randomUUID } from "node:crypto";
import type { ProviderModelConfig } from "@oh-my-pi/pi-coding-agent";
import { AUGMENT_USER_AGENT, validateTenantUrl, type AugmentCredentials } from "../shared/auth.ts";
import { isPlainObject, nonEmptyString } from "../shared/utils.ts";

type OmpThinking = NonNullable<ProviderModelConfig["thinking"]>;
export type OmpEffort = OmpThinking["efforts"][number];

// Fails tsc when the host adds, removes, or renames an Effort value; key order is canonical.
const EFFORT_ORDER = {
  minimal: true,
  low: true,
  medium: true,
  high: true,
  xhigh: true,
  max: true,
  persistent: true,
} satisfies Record<`${OmpEffort}`, true>;
/** Canonical ordered list of OMP reasoning effort levels supported by the host. */
export const OMP_EFFORTS = Object.keys(EFFORT_ORDER) as readonly OmpEffort[];

/** Fallback context window in tokens when registry limits are missing or invalid. */
export const DEFAULT_CONTEXT_WINDOW = 200_000;
/** Fallback maximum output tokens when registry limits are missing or invalid. */
export const DEFAULT_MAX_TOKENS = 64_000;
/** Default HTTP timeout in milliseconds for `POST <tenantURL>/get-models`. */
export const GET_MODELS_TIMEOUT_MS = 12_000;

const LA_DATE_FORMATTER = new Intl.DateTimeFormat("en-CA", {
  timeZone: "America/Los_Angeles",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});
const CALENDAR_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

export interface AugmentThinkingConfig {
  mode: "effort";
  efforts: readonly OmpEffort[];
  defaultLevel?: OmpEffort;
}

export interface AugmentModelCost {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
}

export interface AugmentModelConfig {
  id: string;
  name: string;
  baseUrl: string;
  reasoning: boolean;
  thinking?: AugmentThinkingConfig;
  supportsTools: true;
  input: ("text" | "image")[];
  cost: AugmentModelCost;
  contextWindow: number;
  maxTokens: number;
}

// Base LLM token rates in USD per 1M tokens from https://docs.augmentcode.com/models/token-based-pricing
// (verified 2026-12-22; excludes plan-specific service fees, surcharges, and long-context tier multipliers,
// while live per-turn billing_metadata.cost_usd remains authoritative on responses).
// Claude Opus 5.6 and Sonnet 5.6 follow Augment's public API list-price rule (Sonnet 5.6 also verified live).
const ZERO_MODEL_COST: Readonly<AugmentModelCost> = Object.freeze({
  input: 0,
  output: 0,
  cacheRead: 0,
  cacheWrite: 0,
});

interface ModelPricingEntry {
  ids: readonly string[];
  displayNames: readonly string[];
  cost: Readonly<AugmentModelCost>;
}

const PRICING_ENTRIES: readonly ModelPricingEntry[] = [
  {
    ids: ["claude-fable-5-2"],
    displayNames: ["Claude Fable 5.2"],
    cost: { input: 8, output: 40, cacheRead: 0.2, cacheWrite: 10 },
  },
  {
    ids: ["claude-fable-5-1"],
    displayNames: ["Claude Fable 5.1"],
    cost: { input: 10, output: 50, cacheRead: 0.25, cacheWrite: 12.5 },
  },
  {
    ids: ["claude-fable-5"],
    displayNames: ["Claude Fable 5"],
    cost: { input: 10, output: 50, cacheRead: 1, cacheWrite: 12.5 },
  },
  {
    ids: ["claude-opus-5-6"],
    displayNames: ["Claude Opus 5.6"],
    cost: { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 5 },
  },
  {
    ids: ["claude-opus-5-5"],
    displayNames: ["Claude Opus 5.5"],
    cost: { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 5 },
  },
  {
    ids: ["claude-opus-5"],
    displayNames: ["Claude Opus 5"],
    cost: { input: 5, output: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  },
  {
    ids: ["claude-opus-4-8"],
    displayNames: ["Claude Opus 4.8"],
    cost: { input: 5, output: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  },
  {
    ids: ["claude-opus-4-7"],
    displayNames: ["Claude Opus 4.7"],
    cost: { input: 5, output: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  },
  {
    ids: ["claude-opus-4-6"],
    displayNames: ["Claude Opus 4.6"],
    cost: { input: 5, output: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  },
  {
    ids: ["claude-sonnet-5-6"],
    displayNames: ["Claude Sonnet 5.6"],
    cost: { input: 2, output: 10, cacheRead: 0.1, cacheWrite: 2.5 },
  },
  {
    ids: ["claude-sonnet-5-5"],
    displayNames: ["Claude Sonnet 5.5"],
    cost: { input: 2, output: 10, cacheRead: 0.1, cacheWrite: 2.5 },
  },
  {
    ids: ["claude-sonnet-5"],
    displayNames: ["Claude Sonnet 5"],
    cost: { input: 2, output: 10, cacheRead: 0.2, cacheWrite: 2.5 },
  },
  {
    ids: ["claude-sonnet-4-6"],
    displayNames: ["Claude Sonnet 4.6"],
    cost: { input: 3, output: 15, cacheRead: 0.3, cacheWrite: 3.75 },
  },
  {
    ids: ["claude-haiku-5-5"],
    displayNames: ["Claude Haiku 5.5"],
    cost: { input: 0.1, output: 0.5, cacheRead: 0.01, cacheWrite: 0.125 },
  },
  {
    ids: ["claude-haiku-4-5"],
    displayNames: ["Claude Haiku 4.5"],
    cost: { input: 1, output: 5, cacheRead: 0.1, cacheWrite: 1.25 },
  },
  {
    ids: ["deepseek-4-1-flash-1214", "deepseek-4-1-flash-1017", "deepseek-4-1-flash"],
    displayNames: ["DeepSeek V4.1 Flash 1214", "DeepSeek V4.1 Flash 1017", "DeepSeek V4.1 Flash"],
    cost: { input: 0.15, output: 0.6, cacheRead: 0.003, cacheWrite: 0.15 },
  },
  {
    ids: ["gemini-4-carbon"],
    displayNames: ["Gemini 4 Carbon"],
    cost: { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 4 },
  },
  {
    ids: ["gemini-4-argon"],
    displayNames: ["Gemini 4 Argon"],
    cost: { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 4 },
  },
  {
    ids: ["gemini-4-neon"],
    displayNames: ["Gemini 4 Neon"],
    cost: { input: 3, output: 15, cacheRead: 0.15, cacheWrite: 3 },
  },
  {
    ids: ["gemini-helium"],
    displayNames: ["Gemini Helium"],
    cost: { input: 1.5, output: 7.5, cacheRead: 0.075, cacheWrite: 1.5 },
  },
  {
    ids: ["gemini-4-flash"],
    displayNames: ["Gemini 4 Hydrogen"],
    cost: { input: 1.5, output: 7.5, cacheRead: 0.075, cacheWrite: 1.5 },
  },
  {
    ids: ["gemini-3-8-flash"],
    displayNames: ["Gemini 3.8 Flash"],
    cost: { input: 0.75, output: 3.75, cacheRead: 0.075, cacheWrite: 0.75 },
  },
  {
    ids: ["gemini-3-7-flash"],
    displayNames: ["Gemini 3.7 Flash"],
    cost: { input: 0.75, output: 3.75, cacheRead: 0.075, cacheWrite: 0.75 },
  },
  {
    ids: ["gemini-3-1-pro-preview"],
    displayNames: ["Gemini 3.1 Pro"],
    cost: { input: 2, output: 12, cacheRead: 0.2, cacheWrite: 2 },
  },
  {
    ids: ["glm-5-4"],
    displayNames: ["GLM 5.4"],
    cost: { input: 1.4, output: 4.4, cacheRead: 0.18, cacheWrite: 1.4 },
  },
  {
    ids: ["glm-5-3"],
    displayNames: ["GLM 5.3 Flash"],
    cost: { input: 0.15, output: 0.5, cacheRead: 0.03, cacheWrite: 0.15 },
  },
  {
    ids: ["gpt-6-3-astra"],
    displayNames: ["GPT-6.3 Astra"],
    cost: { input: 8, output: 40, cacheRead: 0.4, cacheWrite: 10 },
  },
  {
    ids: ["gpt-6-2-astra"],
    displayNames: ["GPT-6.2 Astra"],
    cost: { input: 8, output: 40, cacheRead: 0.4, cacheWrite: 10 },
  },
  {
    ids: ["gpt-6-2-sol"],
    displayNames: ["GPT-6.2 Sol"],
    cost: { input: 2, output: 10, cacheRead: 0.1, cacheWrite: 2.5 },
  },
  {
    ids: ["gpt-6-astra"],
    displayNames: ["GPT-6 Astra"],
    cost: { input: 10, output: 50, cacheRead: 1, cacheWrite: 12.5 },
  },
  {
    ids: ["gpt-6-1-sol"],
    displayNames: ["GPT-6.1 Sol"],
    cost: { input: 2, output: 10, cacheRead: 0.1, cacheWrite: 2.5 },
  },
  {
    ids: ["gpt-6-1-terra"],
    displayNames: ["GPT-6.1 Terra"],
    cost: { input: 1, output: 5, cacheRead: 0.05, cacheWrite: 1.25 },
  },
  {
    ids: ["gpt-6-sol"],
    displayNames: ["GPT-6 Sol"],
    cost: { input: 2, output: 10, cacheRead: 0.2, cacheWrite: 2.5 },
  },
  {
    ids: ["gpt-6-luna"],
    displayNames: ["GPT-6 Luna"],
    cost: { input: 0.1, output: 0.5, cacheRead: 0.01, cacheWrite: 0.125 },
  },
  {
    ids: ["gpt-5-6-sol"],
    displayNames: ["GPT-5.6 Sol"],
    cost: { input: 5, output: 30, cacheRead: 0.5, cacheWrite: 6.25 },
  },
  {
    ids: ["gpt-5-6-terra"],
    displayNames: ["GPT-5.6 Terra"],
    cost: { input: 2, output: 12, cacheRead: 0.2, cacheWrite: 2.5 },
  },
  {
    ids: ["gpt-5-6-luna"],
    displayNames: ["GPT-5.6 Luna"],
    cost: { input: 0.2, output: 1.2, cacheRead: 0.02, cacheWrite: 0.25 },
  },
  {
    ids: ["gpt-5-5"],
    displayNames: ["GPT-5.5"],
    cost: { input: 5, output: 30, cacheRead: 0.5, cacheWrite: 5 },
  },
  {
    ids: ["grok-4-7"],
    displayNames: ["Grok 4.7"],
    cost: { input: 2, output: 6, cacheRead: 0.5, cacheWrite: 2 },
  },
  {
    ids: ["grok-4-6"],
    displayNames: ["Grok 4.6"],
    cost: { input: 2, output: 6, cacheRead: 0.5, cacheWrite: 2 },
  },
  {
    ids: ["grok-4-5"],
    displayNames: ["Grok 4.5"],
    cost: { input: 2, output: 6, cacheRead: 0.3, cacheWrite: 2 },
  },
  {
    ids: ["kimi-k3p1-pro"],
    displayNames: ["Kimi K3.1 Pro"],
    cost: { input: 2, output: 10, cacheRead: 0.2, cacheWrite: 2 },
  },
  {
    ids: ["kimi-k3"],
    displayNames: ["Kimi K3"],
    cost: { input: 3, output: 15, cacheRead: 0.3, cacheWrite: 3 },
  },
];

const MODEL_COST_BY_ID = new Map<string, Readonly<AugmentModelCost>>();
const MODEL_COST_BY_NAME = new Map<string, Readonly<AugmentModelCost>>();
for (const entry of PRICING_ENTRIES) {
  const frozen = Object.freeze({ ...entry.cost });
  for (const id of entry.ids) {
    MODEL_COST_BY_ID.set(id, frozen);
  }
  for (const displayName of entry.displayNames) {
    MODEL_COST_BY_NAME.set(displayName.toLowerCase(), frozen);
  }
}

/** Resolves published USD per 1M base token rates by model id, then display name, else zero (e.g. routed Prism). */
export function resolveModelCost(id: string, displayName?: string): AugmentModelCost {
  const byId = MODEL_COST_BY_ID.get(id);
  if (byId) {
    return { ...byId };
  }
  const normalizedName = nonEmptyString(displayName)?.toLowerCase();
  const byName = normalizedName ? MODEL_COST_BY_NAME.get(normalizedName) : undefined;
  if (byName) {
    return { ...byName };
  }
  return { ...ZERO_MODEL_COST };
}

export interface ParsedModelRegistry {
  models: AugmentModelConfig[];
  upgrades: Record<string, string>;
}

export interface FetchAugmentModelsOptions {
  userAgent?: string;
  requestSessionId?: string;
  timeoutMs?: number;
  now?: Date;
  fetchImpl?: typeof globalThis.fetch;
  signal?: AbortSignal;
}

/** Returns `true` when `deprecationDate` is a real `YYYY-MM-DD` calendar date on or before today in `America/Los_Angeles`. */
export function isDeprecatedInLA(deprecationDate: unknown, now: Date = new Date()): boolean {
  if (typeof deprecationDate !== "string") {
    return false;
  }
  const match = CALENDAR_DATE_RE.exec(deprecationDate);
  if (!match) {
    return false;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() + 1 !== month ||
    parsed.getUTCDate() !== day
  ) {
    return false;
  }
  return deprecationDate <= LA_DATE_FORMATTER.format(now);
}

/** Resolves `contextWindow` and `maxTokens` all-or-nothing; falls back to defaults unless both are positive safe integers with `context > output`. */
export function resolveLimits(entry: { maxContextTokens?: unknown; maxOutputTokens?: unknown }): {
  contextWindow: number;
  maxTokens: number;
} {
  const ctx = entry.maxContextTokens;
  const out = entry.maxOutputTokens;
  if (
    typeof ctx === "number" &&
    typeof out === "number" &&
    Number.isSafeInteger(ctx) &&
    Number.isSafeInteger(out) &&
    ctx > 0 &&
    out > 0 &&
    ctx > out
  ) {
    return { contextWindow: ctx, maxTokens: out };
  }
  return { contextWindow: DEFAULT_CONTEXT_WINDOW, maxTokens: DEFAULT_MAX_TOKENS };
}

/** Intersects Augment `effortLevels` with {@link OMP_EFFORTS} in canonical order, keeping `defaultEffortLevel` only if present in that intersection. */
export function resolveThinkingConfig(
  effortLevels: unknown,
  defaultEffortLevel?: unknown,
): AugmentThinkingConfig | undefined {
  if (!Array.isArray(effortLevels)) {
    return undefined;
  }
  const seen = new Set<string>();
  for (const item of effortLevels) {
    if (typeof item === "string") {
      seen.add(item);
    }
  }
  const efforts = OMP_EFFORTS.filter((level) => seen.has(level));
  if (efforts.length === 0) {
    return undefined;
  }
  const defaultLevel = efforts.find((level) => level === defaultEffortLevel);
  return defaultLevel === undefined
    ? { mode: "effort", efforts }
    : { mode: "effort", efforts, defaultLevel };
}

/**
 * Parses `feature_flags.model_info_registry` (object or JSON string) into active model configs sorted by `(priority, id)`
 * and upgrade mappings. Throws if `tenantURL` is invalid or the registry is not valid JSON object data.
 */
export function parseModelRegistry(
  rawRegistryJson: unknown,
  tenantURL: string,
  now: Date = new Date(),
): ParsedModelRegistry {
  const baseUrl = validateTenantUrl(tenantURL);
  let registryValue: unknown = rawRegistryJson;
  if (typeof rawRegistryJson === "string") {
    try {
      registryValue = JSON.parse(rawRegistryJson);
    } catch {
      throw new Error("Augment model_info_registry is not valid JSON");
    }
  }
  if (!isPlainObject(registryValue)) {
    throw new Error("Augment model_info_registry must be a JSON object");
  }

  const upgrades: Record<string, string> = {};
  const entries: { priority: number; model: AugmentModelConfig }[] = [];

  for (const [id, rawEntry] of Object.entries(registryValue)) {
    if (!isPlainObject(rawEntry)) {
      continue;
    }
    const entry = rawEntry;
    const upgradeTarget = nonEmptyString(entry.recommendedUpgradeModel);
    if (upgradeTarget) {
      upgrades[id] = upgradeTarget;
    }
    if (entry.disabled === true || isDeprecatedInLA(entry.deprecationDate, now)) {
      continue;
    }
    const thinking = resolveThinkingConfig(entry.effortLevels, entry.defaultEffortLevel);
    const name = nonEmptyString(entry.displayName) ?? nonEmptyString(entry.shortName) ?? id;
    const priority =
      typeof entry.priority === "number" && Number.isFinite(entry.priority)
        ? entry.priority
        : Number.MAX_SAFE_INTEGER;
    const { contextWindow, maxTokens } = resolveLimits(entry);
    const model: AugmentModelConfig = {
      id,
      name,
      baseUrl,
      reasoning: Boolean(thinking),
      ...(thinking ? { thinking } : {}),
      supportsTools: true,
      input: ["text", "image"],
      cost: resolveModelCost(id, name),
      contextWindow,
      maxTokens,
    };
    entries.push({ priority, model });
  }

  entries.sort((a, b) => {
    if (a.priority !== b.priority) {
      return a.priority - b.priority;
    }
    return a.model.id < b.model.id ? -1 : a.model.id > b.model.id ? 1 : 0;
  });

  return { models: entries.map((item) => item.model), upgrades };
}

/**
 * Fetches live Augment models via `POST <tenantURL>/get-models` with `redirect: "error"` and a 12s default timeout.
 * Throws on non-2xx responses, invalid JSON, or missing `model_info_registry`.
 */
export async function fetchAugmentModels(
  creds: AugmentCredentials,
  opts?: FetchAugmentModelsOptions,
): Promise<ParsedModelRegistry> {
  const origin = validateTenantUrl(creds.tenantURL);
  const fetchImpl = opts?.fetchImpl ?? globalThis.fetch;
  const timeoutSignal = AbortSignal.timeout(opts?.timeoutMs ?? GET_MODELS_TIMEOUT_MS);
  const signal = opts?.signal ? AbortSignal.any([opts.signal, timeoutSignal]) : timeoutSignal;

  const response = await fetchImpl(`${origin}/get-models`, {
    method: "POST",
    redirect: "error",
    headers: {
      Authorization: `Bearer ${creds.accessToken}`,
      "Content-Type": "application/json",
      "User-Agent": opts?.userAgent ?? AUGMENT_USER_AGENT,
      "x-request-id": randomUUID(),
      "x-request-session-id": opts?.requestSessionId ?? randomUUID(),
    },
    body: "{}",
    signal,
  });
  if (!response.ok) {
    throw new Error(`Augment /get-models failed with HTTP ${response.status}`);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch (err) {
    if (err instanceof SyntaxError) {
      throw new Error("Augment /get-models returned invalid JSON", { cause: err });
    }
    throw err;
  }
  const featureFlags = isPlainObject(body) ? body.feature_flags : undefined;
  const rawRegistry = isPlainObject(featureFlags) ? featureFlags.model_info_registry : undefined;
  if (
    rawRegistry === undefined ||
    rawRegistry === null ||
    (typeof rawRegistry === "string" && rawRegistry.trim().length === 0)
  ) {
    throw new Error("Augment /get-models response is missing model_info_registry");
  }
  return parseModelRegistry(rawRegistry, origin, opts?.now);
}
