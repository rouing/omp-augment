/**
 * @module shared/utils
 * Dependency-free runtime helpers shared by `shared/`, `provider/`, and `cosmos/`.
 */

/** Per-turn token counts and USD cost breakdown matching OMP's assistant message usage shape. */
export interface TokenUsage {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  totalTokens: number;
  cost: { input: number; output: number; cacheRead: number; cacheWrite: number; total: number };
}

/** Narrows `value` to a non-null, non-array object (does not restrict prototype). */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Returns `value.trim()` when `value` is a string with at least one non-whitespace char, else `undefined`. */
export function nonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Returns a fresh zero-initialized {@link TokenUsage} object safe for mutation. */
export function emptyUsage(): TokenUsage {
  return {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
    totalTokens: 0,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
  };
}

/** Upper bound in milliseconds callers apply when honoring an HTTP `Retry-After` delay. */
export const MAX_RETRY_AFTER_MS = 10_000;
const DELTA_SECONDS_RE = /^\d+$/;
const IMF_FIXDATE_RE =
  /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/;
const RFC850_DATE_RE =
  /^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), \d{2}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-\d{2} \d{2}:\d{2}:\d{2} GMT$/;
const ASCTIME_DATE_RE =
  /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (?:\d{2}| \d) \d{2}:\d{2}:\d{2} \d{4}$/;

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or IMF-fixdate/RFC 850/asctime GMT date)
 * into a non-negative delay in milliseconds relative to `nowMs`.
 * Returns `undefined` for absent or malformed values; callers decide how to handle malformed headers.
 */
export function parseRetryAfterMs(
  header: string | null | undefined,
  nowMs: number,
): number | undefined {
  const trimmed = nonEmptyString(header);
  if (!trimmed) return undefined;
  if (DELTA_SECONDS_RE.test(trimmed))
    return Math.min(Number(trimmed) * 1000, Number.MAX_SAFE_INTEGER);
  let dateMs: number;
  if (IMF_FIXDATE_RE.test(trimmed) || RFC850_DATE_RE.test(trimmed)) {
    dateMs = Date.parse(trimmed);
  } else if (ASCTIME_DATE_RE.test(trimmed)) {
    dateMs = Date.parse(`${trimmed} GMT`);
  } else {
    return undefined;
  }
  return Number.isFinite(dateMs) ? Math.max(0, dateMs - nowMs) : undefined;
}
