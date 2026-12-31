/**
 * @module cosmos/settings
 * Schema, defaults, and layered loader for live Cosmos plugin settings.
 * Security invariant: keys in {@link GLOBAL_ONLY_ENABLE_SETTINGS} may be disabled (`false`)
 * by project overrides but never enabled (`true`).
 */

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { isRecord } from "./types.ts";

export const PLUGIN_NAME = "omp-augment";

export type CosmosSettingSource = "project" | "global" | "env" | "default";

export interface CosmosSettings {
  defaultSpaceId: string;
  defaultListLimit: number;
  pollIntervalSeconds: number;
  pollTimeoutSeconds: number;
  requestTimeoutMs: number;
  defaultWaitForCompletion: boolean;
  enableResidentLifecycleTools: boolean;
  enableDestructiveSessionTools: boolean;
  enableDestructiveAdminTools: boolean;
  enableInfraNetworkTools: boolean;
  enableLocalFileUploadTool: boolean;
  enableCosmosProtocol: boolean;
  hubShortcut: string;
  showStatusBar: boolean;
  transcriptMaxCharsPerBlock: number;
}

interface StringSettingDef {
  type: "string";
  default: string;
  env?: string;
}

interface NumberSettingDef {
  type: "number";
  default: number;
  min: number;
  max: number;
  step: number;
  env?: string;
}

interface BooleanSettingDef {
  type: "boolean";
  default: boolean;
  env?: string;
}

export const COSMOS_SETTINGS_SCHEMA = {
  defaultSpaceId: { type: "string", default: "", env: "OMP_COSMOS_SPACE_ID" },
  defaultListLimit: { type: "number", default: 25, min: 5, max: 100, step: 5 },
  pollIntervalSeconds: { type: "number", default: 3, min: 1, max: 30, step: 1 },
  pollTimeoutSeconds: { type: "number", default: 300, min: 15, max: 1800, step: 15 },
  requestTimeoutMs: { type: "number", default: 30000, min: 5000, max: 120000, step: 5000 },
  defaultWaitForCompletion: { type: "boolean", default: true },
  enableResidentLifecycleTools: { type: "boolean", default: false },
  enableDestructiveSessionTools: { type: "boolean", default: false },
  enableDestructiveAdminTools: { type: "boolean", default: false },
  enableInfraNetworkTools: { type: "boolean", default: false },
  enableLocalFileUploadTool: { type: "boolean", default: false },
  enableCosmosProtocol: { type: "boolean", default: true },
  hubShortcut: { type: "string", default: "alt+shift+a" },
  showStatusBar: { type: "boolean", default: true },
  transcriptMaxCharsPerBlock: { type: "number", default: 4000, min: 500, max: 20000, step: 500 },
} as const satisfies Record<
  keyof CosmosSettings,
  StringSettingDef | NumberSettingDef | BooleanSettingDef
>;

export const DEFAULT_COSMOS_SETTINGS: Readonly<CosmosSettings> = Object.freeze({
  defaultSpaceId: COSMOS_SETTINGS_SCHEMA.defaultSpaceId.default,
  defaultListLimit: COSMOS_SETTINGS_SCHEMA.defaultListLimit.default,
  pollIntervalSeconds: COSMOS_SETTINGS_SCHEMA.pollIntervalSeconds.default,
  pollTimeoutSeconds: COSMOS_SETTINGS_SCHEMA.pollTimeoutSeconds.default,
  requestTimeoutMs: COSMOS_SETTINGS_SCHEMA.requestTimeoutMs.default,
  defaultWaitForCompletion: COSMOS_SETTINGS_SCHEMA.defaultWaitForCompletion.default,
  enableResidentLifecycleTools: COSMOS_SETTINGS_SCHEMA.enableResidentLifecycleTools.default,
  enableDestructiveSessionTools: COSMOS_SETTINGS_SCHEMA.enableDestructiveSessionTools.default,
  enableDestructiveAdminTools: COSMOS_SETTINGS_SCHEMA.enableDestructiveAdminTools.default,
  enableInfraNetworkTools: COSMOS_SETTINGS_SCHEMA.enableInfraNetworkTools.default,
  enableLocalFileUploadTool: COSMOS_SETTINGS_SCHEMA.enableLocalFileUploadTool.default,
  enableCosmosProtocol: COSMOS_SETTINGS_SCHEMA.enableCosmosProtocol.default,
  hubShortcut: COSMOS_SETTINGS_SCHEMA.hubShortcut.default,
  showStatusBar: COSMOS_SETTINGS_SCHEMA.showStatusBar.default,
  transcriptMaxCharsPerBlock: COSMOS_SETTINGS_SCHEMA.transcriptMaxCharsPerBlock.default,
});

/** Privilege opt-in settings that project overrides may disable (`false`) but never enable (`true`). */
export const GLOBAL_ONLY_ENABLE_SETTINGS: ReadonlySet<keyof CosmosSettings> = new Set([
  "enableResidentLifecycleTools",
  "enableDestructiveSessionTools",
  "enableDestructiveAdminTools",
  "enableInfraNetworkTools",
  "enableLocalFileUploadTool",
  "enableCosmosProtocol",
]);

const SETTING_KEYS = Object.keys(COSMOS_SETTINGS_SCHEMA) as (keyof CosmosSettings)[];

// Reads and parses a JSON file, returning undefined on missing or malformed content.
function readJsonObject(filePath: string): Record<string, unknown> | undefined {
  let raw: string;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- reads fixed .omp settings files under resolved cwd/homeDir
    raw = readFileSync(filePath, "utf8");
  } catch {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function readPluginSettings(doc: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!doc) {
    return {};
  }
  const settingsMap = doc.settings;
  if (isRecord(settingsMap) && isRecord(settingsMap[PLUGIN_NAME])) {
    return settingsMap[PLUGIN_NAME];
  }
  return {};
}

function parseBooleanString(raw: string): boolean | undefined {
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1") {
    return true;
  }
  if (normalized === "false" || normalized === "0") {
    return false;
  }
  return undefined;
}

function coerceValue<K extends keyof CosmosSettings>(
  key: K,
  raw: unknown,
): CosmosSettings[K] | undefined {
  const def = COSMOS_SETTINGS_SCHEMA[key];
  if (def.type === "string") {
    return typeof raw === "string" ? (raw.trim() as CosmosSettings[K]) : undefined;
  }
  if (def.type === "boolean") {
    if (typeof raw === "boolean") {
      return raw as CosmosSettings[K];
    }
    if (typeof raw === "string") {
      return parseBooleanString(raw) as CosmosSettings[K] | undefined;
    }
    return undefined;
  }
  const numeric =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && raw.trim().length > 0
        ? Number(raw.trim())
        : Number.NaN;
  if (!Number.isFinite(numeric)) {
    return undefined;
  }
  const clamped = Math.min(def.max, Math.max(def.min, numeric));
  return clamped as CosmosSettings[K];
}

/**
 * Loads live Cosmos settings with precedence: project override (`.omp/plugin-overrides.json`)
 * > global lockfile (`~/.omp/plugins/omp-plugins.lock.json`) > env > default.
 * Keys in {@link GLOBAL_ONLY_ENABLE_SETTINGS} may only be disabled (`false`) by project overrides, never enabled.
 */
export function loadCosmosSettings(opts?: {
  cwd?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
}): { settings: CosmosSettings; sources: Record<keyof CosmosSettings, CosmosSettingSource> } {
  const cwd = opts?.cwd ?? process.cwd();
  const home = opts?.homeDir ?? homedir();
  const env = opts?.env ?? process.env;

  const projectSettings = readPluginSettings(
    readJsonObject(path.join(cwd, ".omp", "plugin-overrides.json")),
  );
  const globalSettings = readPluginSettings(
    readJsonObject(path.join(home, ".omp", "plugins", "omp-plugins.lock.json")),
  );

  const settings: CosmosSettings = { ...DEFAULT_COSMOS_SETTINGS };
  const sources = {} as Record<keyof CosmosSettings, CosmosSettingSource>;
  const settingsRecord = settings as Record<
    keyof CosmosSettings,
    CosmosSettings[keyof CosmosSettings]
  >;

  const baseLayers: ReadonlyArray<{
    source: Exclude<CosmosSettingSource, "default" | "project">;
    read: (key: keyof CosmosSettings) => unknown;
  }> = [
    {
      source: "global",
      read: (key) => (Object.hasOwn(globalSettings, key) ? globalSettings[key] : undefined),
    },
    {
      source: "env",
      read: (key) => {
        const def = COSMOS_SETTINGS_SCHEMA[key];
        const envName = "env" in def ? def.env : undefined;
        return envName ? env[envName] : undefined;
      },
    },
  ];

  for (const key of SETTING_KEYS) {
    const def = COSMOS_SETTINGS_SCHEMA[key];
    const hasEnvFallback = def.type === "string" && "env" in def;
    let resolved: CosmosSettingSource = "default";
    for (const layer of baseLayers) {
      const raw = layer.read(key);
      const coerced = raw !== undefined ? coerceValue(key, raw) : undefined;
      if (coerced !== undefined && !(hasEnvFallback && coerced === "")) {
        settingsRecord[key] = coerced;
        resolved = layer.source;
        break;
      }
    }
    if (!Object.hasOwn(projectSettings, key)) {
      sources[key] = resolved;
      continue;
    }
    const projectValue = coerceValue(key, projectSettings[key]);
    if (projectValue === undefined) {
      sources[key] = resolved;
      continue;
    }
    if (GLOBAL_ONLY_ENABLE_SETTINGS.has(key)) {
      if (projectValue === false && settingsRecord[key] === true) {
        settingsRecord[key] = false;
        resolved = "project";
      }
    } else {
      settingsRecord[key] = projectValue;
      resolved = "project";
    }
    sources[key] = resolved;
  }

  return { settings, sources };
}
