/**
 * @module cosmos/redaction
 * Zero-import structured redaction engine shared by Cosmos formatting, logging, and error handling.
 * Implements a 4-stage $O(N)$ pipeline:
 * - Stage 0: ANSI/control/format normalizer with soft/hard boundary map.
 * - Stage 1: PEM block & clamped URL userinfo scanners.
 * - Stage 2: Strict RFC 8259 JSON span redactor (flat iterative stack + `JSON.parse`/`stringify`
 *   for decoded string wrappers up to `MAX_JSON_WRAP_DEPTH` — zero backslash-level math).
 * - Stage 3: Plain-text KV/YAML/header/Bearer/JWT scrubber with coarse fail-closed fallback
 *   on broken/malformed JSON.
 * - Stage 4: Unified key classifier & prototype-safe object/error redactor.
 */

// Section 1: Constants, Key Sets & Stage 0 Normalizer
/** Default recursion depth limit for object redaction before emitting `[TRUNCATED_DEPTH]`. */
export const MAX_REDACT_DEPTH = 32;
/** Maximum length in characters returned by {@link sanitizeErrorSnippet}. */
export const MAX_ERROR_SNIPPET_CHARS = 300;
/** Generic placeholder substituted for redacted object values and tokens. */
export const REDACTED_VALUE = "[REDACTED]";
/** Matches any redaction or depth-truncation sentinel emitted by this engine. */
export const REDACTION_MARKER_RE =
  /\[(?:REDACTED(?:_(?:HEADER|SECRET|JWT|NON_PLAIN_OBJECT))?|TRUNCATED_DEPTH)\]/;
/** Matches Unicode control characters (`\p{Cc}`). */
export const CONTROL_CHAR_RE = /\p{Cc}/u;
/** Matches characters forbidden in single-line display names (control, format, default-ignorable, LS/PS). */
export const SINGLE_LINE_DISALLOWED_RE =
  /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/u;

// Literal mirror of REDACTION_MARKER_RE with /g flag (satisfies security/detect-non-literal-regexp).
const REDACTION_MARKER_GLOBAL_RE =
  /\[(?:REDACTED(?:_(?:HEADER|SECRET|JWT|NON_PLAIN_OBJECT))?|TRUNCATED_DEPTH)\]/g;
const REDACTED_SECRET_MARKER = "[REDACTED_SECRET]";
const REDACTED_HEADER_MARKER = "[REDACTED_HEADER]";
const REDACTED_JWT_MARKER = "[REDACTED_JWT]";
const REDACTED_NON_PLAIN_OBJECT = "[REDACTED_NON_PLAIN_OBJECT]";
const TRUNCATED_DEPTH_MARKER = "[TRUNCATED_DEPTH]";
const MAX_CONTAINER_DEPTH = 64;
const MAX_JSON_WRAP_DEPTH = 6;
const MAX_BOOLEAN_PREDICATE_LEN = 8;
const BOUNDARY_SOFT = 1;
const BOUNDARY_HARD = 2;
const EMPTY_BOUNDARIES = new Uint8Array(0);
const FORMAT_CHAR_RE = /^[\p{Cf}\p{Default_Ignorable_Code_Point}]$/u;
const EMOJI_VS_BASE_RE = /\p{Extended_Pictographic}/u;
const EMOJI_ZWJ_PREV_RE = /[\p{Extended_Pictographic}\p{Emoji_Modifier}]/u;
const JOINING_SCRIPT_RE =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Thaana}\p{Script=Nko}\p{Script=Mandaic}\p{Script=Mongolian}]/u;
const PEM_BEGIN_MARKER = "-----BEGIN ";
const PEM_END_MARKER = "-----END ";
const PEM_TRAILER = "-----";
const REDACTION_MARKERS: readonly string[] = [
  REDACTED_SECRET_MARKER,
  REDACTED_HEADER_MARKER,
  REDACTED_JWT_MARKER,
  REDACTED_NON_PLAIN_OBJECT,
  REDACTED_VALUE,
];

interface SecretWordSpec {
  readonly word: string;
  readonly header?: string;
  readonly scalar?: true;
  readonly structural?: true;
  readonly secretKey?: true;
  readonly secretLike?: true;
  readonly forbiddenConfig?: true;
}

const SECRET_WORD_SPECS: readonly SecretWordSpec[] = [
  // Header names (longest first so proxy-authorization beats authorization, set-cookie beats cookie).
  { word: "proxy_authorization", header: "proxy-authorization" },
  {
    word: "authorization",
    header: "authorization",
    scalar: true,
    secretKey: true,
    secretLike: true,
  },
  { word: "x_auth_token", header: "x-auth-token" },
  { word: "set_cookie", header: "set-cookie" },
  { word: "x_api_key", header: "x-api-key", secretKey: true },
  { word: "cookies", header: "cookies", scalar: true, secretKey: true },
  { word: "cookie", header: "cookie", scalar: true, secretKey: true, secretLike: true },
  { word: "secret", scalar: true, secretKey: true, secretLike: true },
  { word: "token", scalar: true, secretKey: true, secretLike: true },
  { word: "password", scalar: true, secretKey: true, secretLike: true },
  { word: "passwd", scalar: true, secretLike: true },
  { word: "passphrase", scalar: true, secretLike: true },
  { word: "credential", scalar: true, secretLike: true },
  { word: "api_key", scalar: true, secretKey: true, secretLike: true },
  { word: "private_key", scalar: true, secretLike: true },
  { word: "secret_key", scalar: true },
  { word: "access_key", scalar: true },
  { word: "signing_key", scalar: true },
  { word: "encryption_key", scalar: true },
  { word: "routing_key", scalar: true, secretKey: true, secretLike: true },
  { word: "webhook_id", scalar: true, secretKey: true },
  { word: "certificate_pem", scalar: true, secretKey: true, secretLike: true },
  { word: "jwks_json", scalar: true, secretKey: true },
  { word: "signingsecret", secretKey: true },
  { word: "webhooksecret", secretKey: true },
  { word: "bearertoken", secretKey: true },
  { word: "accesstoken", secretKey: true },
  { word: "refreshtoken", secretKey: true },
  { word: "clientsecret", secretKey: true },
  { word: "installtoken", secretKey: true },
  { word: "tokens", structural: true },
  { word: "secrets", structural: true },
  { word: "passwords", structural: true },
  { word: "credentials", structural: true },
  { word: "jwks", structural: true, secretLike: true },
  { word: "api_keys", structural: true },
  { word: "private_keys", structural: true },
  { word: "secret_keys", structural: true },
  { word: "access_keys", structural: true },
  { word: "signing_keys", structural: true },
  { word: "encryption_keys", structural: true },
  { word: "routing_keys", structural: true },
  { word: "oauth", secretLike: true },
  { word: "bearer", secretLike: true },
  { word: "signing", secretLike: true },
  { word: "webhook_url", secretLike: true },
  { word: "authheader", forbiddenConfig: true },
  { word: "pat", forbiddenConfig: true },
  { word: "envvarupserts", forbiddenConfig: true },
  { word: "environmentvariables", forbiddenConfig: true },
  { word: "envvars", forbiddenConfig: true },
];

function buildCanonicalKeySet(
  predicate: (spec: SecretWordSpec) => boolean,
): Readonly<Record<string, true>> {
  const entries: Array<[string, true]> = [];
  for (const spec of SECRET_WORD_SPECS) {
    if (predicate(spec)) entries.push([spec.word.replaceAll("_", ""), true]);
  }
  return Object.freeze(Object.fromEntries(entries));
}

/** Frozen lookup table of canonicalized object keys (lowercase, no underscores) always redacted in outbound output. */
export const REDACTED_SECRET_KEYS: Readonly<Record<string, true>> = buildCanonicalKeySet(
  (s) => s.secretKey === true,
);
const FORBIDDEN_CONFIG_SECRET_KEYS: Readonly<Record<string, true>> = buildCanonicalKeySet(
  (s) => s.forbiddenConfig === true,
);
const HEADER_NAMES: readonly string[] = SECRET_WORD_SPECS.flatMap((s) =>
  s.header !== undefined ? [s.header] : [],
);
const SCALAR_SUFFIXES: readonly string[] = SECRET_WORD_SPECS.flatMap((s) =>
  s.scalar === true ? [s.word] : [],
);
const STRUCTURAL_SUFFIXES: readonly string[] = SECRET_WORD_SPECS.flatMap((s) =>
  s.structural === true ? [s.word] : [],
);
const SECRET_LIKE_WORDS: readonly string[] = SECRET_WORD_SPECS.flatMap((s) =>
  s.secretLike === true ? [s.word.replaceAll("_", "")] : [],
);
const BOOLEAN_PREDICATE_PREFIXES: Readonly<Record<string, true>> = Object.freeze({
  has: true,
  is: true,
  requires: true,
  require: true,
  needs: true,
  allow: true,
  allows: true,
  enable: true,
  enabled: true,
  disable: true,
  disabled: true,
  supports: true,
  use: true,
  uses: true,
});

const KEY_KIND_NONE = 0;
const KEY_KIND_HEADER = 1;
const KEY_KIND_SCALAR = 2;
const KEY_KIND_STRUCTURAL = 3;
type KeyKind = 0 | 1 | 2 | 3;

const FIELD_NONE = 0;
const FIELD_NAME_KEY = 1;
const FIELD_VALUE = 2;
const FIELD_DIRECT_SECRET = 3;
const FIELD_DIRECT_BOOL_PRED = 4;
const FIELD_DIRECT_STRUCTURAL = 5;

interface NormalizedText {
  readonly clean: string;
  readonly boundaries: Uint8Array;
}
interface CsiFrame {
  readonly outOffset: number;
  readonly outArrayLen: number;
  state: 0 | 1;
  needsParamAfterNested: boolean;
}
interface TextSpan {
  readonly start: number;
  readonly end: number;
  readonly replacement: string;
}
interface RedactionSpan {
  readonly start: number;
  readonly end: number;
  readonly text: string;
  readonly coverTo?: number;
}
interface UrlAuthorityInfo {
  readonly authStart: number;
  readonly redactEnd: number;
}
interface SuffixClassification {
  readonly kind: KeyKind;
  readonly matchStart: number;
}
interface ObjectKeyClassification {
  readonly isRedactedOutput: boolean;
  readonly isStructuralOnly: boolean;
}
interface JwtProbe {
  readonly seg2End: number;
  readonly seg3End: number;
}
interface TagChainInfo {
  readonly pos: number;
  readonly lastTag: number;
  readonly lastStart: number;
}
interface YamlSuffixInfo {
  readonly kind: "empty" | "indicator" | "plain";
  readonly pos: number;
  readonly lastTag: number;
  readonly commentStart: number;
}
interface CachedIdentClass {
  readonly runStart: number;
  readonly cls: SuffixClassification;
}
interface KeyMatch {
  readonly kind: KeyKind;
  readonly spanStart: number;
  readonly runStart: number;
  readonly runEnd: number;
  readonly sepStart: number;
  readonly sepEnd: number;
  readonly sep: string;
  readonly hasClosingQuote: boolean;
  readonly isEntryKey: boolean;
}

const NONE_CLASSIFICATION: SuffixClassification = { kind: KEY_KIND_NONE, matchStart: -1 };

function stripRedactionMarkers(text: string): string {
  // Space-bounded neutral digit prevents fused words (`pass <JWT> word` -> `pass 0 word`).
  return text.includes("[") ? text.replace(REDACTION_MARKER_GLOBAL_RE, " 0 ") : text;
}

function getBoundary(boundaries: Uint8Array, index: number): number {
  return index >= 0 && index < boundaries.length ? (boundaries[index] ?? 0) : 0;
}

function isCommonFormatOrIgnorable(cp: number): boolean {
  return (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x061c ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    (cp >= 0xfff9 && cp <= 0xfffb)
  );
}

function isPurePrintableAscii(raw: string): boolean {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if ((code < 0x20 || code > 0x7e) && code !== 0x0a && code !== 0x09) return false;
  }
  return true;
}

function isAsciiUpper(c: number): boolean {
  return c >= 0x41 && c <= 0x5a;
}
function isAsciiDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}
function isAsciiLetter(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}
function isHexDigit(c: number): boolean {
  return isAsciiDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}
function isIdentChar(c: number): boolean {
  return isAsciiLetter(c) || isAsciiDigit(c) || c === 0x5f || c === 0x2d;
}
function isHorizWs(c: number): boolean {
  return c === 0x20 || c === 0x09;
}
function isJsonWs(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}
function isEqRunDelim(c: number): boolean {
  return c === 0x2c || c === 0x3b || c === 0x5d || c === 0x7d;
}
function isSchemeBodyChar(c: number): boolean {
  return isAsciiLetter(c) || isAsciiDigit(c) || c === 0x2b || c === 0x2d || c === 0x2e;
}
function isPrevContainerChar(c: number): boolean {
  return c === 0x7b || c === 0x5b || c === 0x2c || c === 0x3a || c === 0x3d || c === 0x28;
}
function isBareStop(c: number): boolean {
  return isSpace(c) || c === 0x2c || c === 0x3b || c === 0x7d || c === 0x5d;
}
function isBareContChar(c: number): boolean {
  return isIdentChar(c) || c === 0x2e || c === 0x7e || c === 0x2b || c === 0x2f || c === 0x3d;
}

function isSpace(code: number): boolean {
  if (code <= 0x20) return code === 0x20 || (code >= 0x09 && code <= 0x0d);
  if (code < 0xa0) return false;
  return (
    code === 0xa0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000 ||
    code === 0xfeff
  );
}

function endsWithAsciiCI(text: string, start: number, end: number, suffixLower: string): boolean {
  const sLen = suffixLower.length;
  if (end - start < sLen) return false;
  const off = end - sLen;
  for (let k = 0; k < sLen; k += 1) {
    if ((text.charCodeAt(off + k) | 0x20) !== suffixLower.charCodeAt(k)) return false;
  }
  return true;
}

/** Surrogate-safe UTF-16 prefix truncation; backs off 1 code unit to avoid splitting a surrogate pair. */
export function sliceSafeUtf16(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  if (text.length <= maxChars) return text;
  const last = text.charCodeAt(maxChars - 1);
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? maxChars - 1 : maxChars);
}

function isAllowedDisplayFormatChar(
  cp: number,
  prevCp: number,
  nextCp: number,
  prevValidVs16: boolean,
): boolean {
  if (prevCp === -1) return false;
  const prevStr = String.fromCodePoint(prevCp);
  if (cp === 0xfe0f) {
    const isKeycap = (prevCp >= 0x30 && prevCp <= 0x39) || prevCp === 0x23 || prevCp === 0x2a;
    return EMOJI_VS_BASE_RE.test(prevStr) || (isKeycap && nextCp === 0x20e3);
  }
  if (nextCp === -1) return false;
  const nextStr = String.fromCodePoint(nextCp);
  if (cp === 0x200d) {
    const emoji =
      (prevValidVs16 || prevCp === 0x20e3 || EMOJI_ZWJ_PREV_RE.test(prevStr)) &&
      EMOJI_VS_BASE_RE.test(nextStr);
    return emoji || (JOINING_SCRIPT_RE.test(prevStr) && JOINING_SCRIPT_RE.test(nextStr));
  }
  return cp === 0x200c && JOINING_SCRIPT_RE.test(prevStr) && JOINING_SCRIPT_RE.test(nextStr);
}

/** Validates human-facing display names against {@link SINGLE_LINE_DISALLOWED_RE}, permitting ZWNJ/ZWJ/VS16 only in valid joining/emoji contexts. */
export function hasDisallowedDisplayNameChars(value: string): boolean {
  if (!SINGLE_LINE_DISALLOWED_RE.test(value)) return false;
  let prevCp = -1;
  let prevValidVs16 = false;
  let i = 0;
  while (i < value.length) {
    const cp = value.codePointAt(i);
    if (cp === undefined) return true;
    const width = cp > 0xffff ? 2 : 1;
    if (!SINGLE_LINE_DISALLOWED_RE.test(value.slice(i, i + width))) {
      prevCp = cp;
      prevValidVs16 = false;
      i += width;
      continue;
    }
    if (cp !== 0x200c && cp !== 0x200d && cp !== 0xfe0f) return true;
    const nextCp = i + width < value.length ? (value.codePointAt(i + width) ?? -1) : -1;
    if (!isAllowedDisplayFormatChar(cp, prevCp, nextCp, prevValidVs16)) return true;
    prevValidVs16 = cp === 0xfe0f;
    prevCp = cp;
    i += width;
  }
  return false;
}

function handleCsiChar(
  raw: string,
  i: number,
  code: number,
  out: string[],
  outLenRef: { value: number },
  boundaries: Uint8Array,
  csiStack: CsiFrame[],
): void {
  const top = csiStack[csiStack.length - 1];
  if (top !== undefined && code >= 0x40 && code <= 0x7e && !top.needsParamAfterNested) {
    const prevLen = outLenRef.value;
    out.length = top.outArrayLen;
    outLenRef.value = top.outOffset;
    boundaries.fill(0, top.outOffset + 1, prevLen + 1);
    boundaries[top.outOffset] = (boundaries[top.outOffset] ?? 0) | BOUNDARY_SOFT;
    csiStack.pop();
    const outer = csiStack[csiStack.length - 1];
    if (outer !== undefined) {
      if (outer.state === 0) outer.needsParamAfterNested = true;
      else csiStack.length = 0;
    }
    return;
  }
  if (top !== undefined && code >= 0x30 && code <= 0x3f) {
    if (top.state === 0) top.needsParamAfterNested = false;
    else csiStack.length = 0;
  } else if (top !== undefined && code >= 0x20 && code <= 0x2f && !top.needsParamAfterNested) {
    top.state = 1;
  } else {
    csiStack.length = 0;
  }
  out.push(raw.charAt(i));
  outLenRef.value += 1;
}

function isDroppedNonAscii(raw: string, i: number, code: number, strip: boolean): number {
  if (!strip) return 0;
  if (code >= 0xd800 && code <= 0xdbff && i + 1 < raw.length) {
    const low = raw.charCodeAt(i + 1);
    if (low >= 0xdc00 && low <= 0xdfff) {
      return FORMAT_CHAR_RE.test(raw.slice(i, i + 2)) ? 2 : -2;
    }
  }
  if (
    (code >= 0xd800 && code <= 0xdfff) ||
    isCommonFormatOrIgnorable(code) ||
    FORMAT_CHAR_RE.test(raw.charAt(i))
  ) {
    return 1;
  }
  return 0;
}

function consumeEscAt(
  raw: string,
  i: number,
  csiStack: CsiFrame[],
  out: string[],
  outLenRef: { value: number },
  boundaries: Uint8Array,
  skipOsc: (start: number) => number,
): number {
  const len = raw.length;
  const next = i + 1 < len ? raw.charCodeAt(i + 1) : -1;
  if (next === 0x5b) {
    csiStack.push({
      outOffset: outLenRef.value,
      outArrayLen: out.length,
      state: 0,
      needsParamAfterNested: false,
    });
    boundaries[outLenRef.value] = (boundaries[outLenRef.value] ?? 0) | BOUNDARY_SOFT;
    out.push("[");
    outLenRef.value += 1;
    return i + 2;
  }
  csiStack.length = 0;
  boundaries[outLenRef.value] = (boundaries[outLenRef.value] ?? 0) | BOUNDARY_SOFT;
  if (next === 0x5d) return skipOsc(i + 2);
  if ((next === 0x28 || next === 0x29 || next === 0x2a || next === 0x2b) && i + 2 < len) {
    const desig = raw.charCodeAt(i + 2);
    const after = i + 3 < len ? raw.charCodeAt(i + 3) : -1;
    if ((isAsciiDigit(desig) || isAsciiUpper(desig)) && !isAsciiLetter(after)) return i + 3;
  }
  return i + ((next >= 0x40 && next <= 0x5a) || (next >= 0x5c && next <= 0x5f) ? 2 : 1);
}

function normalizeWithBoundaries(raw: string, stripFormatAndLineSeps: boolean): NormalizedText {
  const len = raw.length;
  if (len === 0 || isPurePrintableAscii(raw)) return { clean: raw, boundaries: EMPTY_BOUNDARIES };
  const out: string[] = [];
  const outLenRef = { value: 0 };
  let runStart = -1;
  const boundaries = new Uint8Array(len + 1);
  const csiStack: CsiFrame[] = [];
  let oscCheckedUntil = 0;

  const flushRun = (end: number): void => {
    if (runStart !== -1 && end > runStart) out.push(raw.slice(runStart, end));
    runStart = -1;
  };
  const setBoundary = (bit: number): void => {
    boundaries[outLenRef.value] = (boundaries[outLenRef.value] ?? 0) | bit;
  };
  const skipOsc = (start: number): number => {
    if (start < oscCheckedUntil) return start;
    let stopAt = len;
    for (let p = start; p < len; p += 1) {
      const ch = raw.charCodeAt(p);
      if (ch === 0x07 || ch === 0x9c) return p + 1;
      if (ch === 0x1b && p + 1 < len && raw.charCodeAt(p + 1) === 0x5c) return p + 2;
      if (ch === 0x1b || ch === 0x9d) {
        stopAt = p;
        break;
      }
    }
    oscCheckedUntil = stopAt;
    return start;
  };

  let i = 0;
  while (i < len) {
    const code = raw.charCodeAt(i);
    if (code === 0x1b) {
      flushRun(i);
      i = consumeEscAt(raw, i, csiStack, out, outLenRef, boundaries, skipOsc);
      continue;
    }
    if (code === 0x9b) {
      flushRun(i);
      const next = i + 1 < len ? raw.charCodeAt(i + 1) : -1;
      if ((next >= 0x30 && next <= 0x3f) || next === 0x6d) {
        csiStack.push({
          outOffset: outLenRef.value,
          outArrayLen: out.length,
          state: 0,
          needsParamAfterNested: false,
        });
      } else {
        csiStack.length = 0;
      }
      setBoundary(BOUNDARY_SOFT);
      i += 1;
      continue;
    }
    if (code === 0x9d) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT);
      i = skipOsc(i + 1);
      continue;
    }
    if (code === 0x0d && i + 1 < len && raw.charCodeAt(i + 1) === 0x0a) {
      flushRun(i);
      csiStack.length = 0;
      out.push("\n");
      outLenRef.value += 1;
      i += 2;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0b ||
      code === 0x0c ||
      code === 0x85 ||
      (stripFormatAndLineSeps && (code === 0x2028 || code === 0x2029))
    ) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT | BOUNDARY_HARD);
      i += 1;
      continue;
    }
    if (
      (code >= 0x00 && code <= 0x08) ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f)
    ) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT);
      i += 1;
      continue;
    }
    if (code >= 0x80) {
      csiStack.length = 0;
      const drop = isDroppedNonAscii(raw, i, code, stripFormatAndLineSeps);
      if (drop > 0) {
        flushRun(i);
        setBoundary(BOUNDARY_SOFT);
        i += drop;
      } else {
        if (runStart === -1) runStart = i;
        const width = drop === -2 ? 2 : 1;
        outLenRef.value += width;
        i += width;
      }
      continue;
    }
    if (csiStack.length > 0) {
      handleCsiChar(raw, i, code, out, outLenRef, boundaries, csiStack);
      i += 1;
      continue;
    }
    if (runStart === -1) runStart = i;
    outLenRef.value += 1;
    i += 1;
  }
  flushRun(len);
  return { clean: out.join(""), boundaries: boundaries.subarray(0, outLenRef.value + 1) };
}

function replaceSpansWithBoundaries(
  clean: string,
  boundaries: Uint8Array,
  spans: readonly TextSpan[],
): NormalizedText {
  if (spans.length === 0) return { clean, boundaries };
  let totalLen = clean.length;
  for (const span of spans) totalLen += span.replacement.length - (span.end - span.start);
  const outParts: string[] = [];
  const outBoundaries = new Uint8Array(totalLen + 1);
  let cursor = 0;
  let outPos = 0;
  for (const span of spans) {
    if (span.start > cursor) {
      outParts.push(clean.slice(cursor, span.start));
      for (let j = cursor; j < span.start; j += 1) {
        outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, j);
        outPos += 1;
      }
    }
    outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, span.start);
    outParts.push(span.replacement);
    outPos += span.replacement.length;
    outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, span.end);
    cursor = span.end;
  }
  if (cursor < clean.length) {
    outParts.push(clean.slice(cursor));
    for (let j = cursor; j <= clean.length; j += 1) {
      outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, j);
      outPos += 1;
    }
  } else {
    outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, clean.length);
  }
  return { clean: outParts.join(""), boundaries: outBoundaries };
}

function replaceLiteralWithBoundaries(
  clean: string,
  boundaries: Uint8Array,
  needle: string,
  replacement: string,
): NormalizedText {
  if (needle.length === 0) return { clean, boundaries };
  const spans: TextSpan[] = [];
  let cursor = 0;
  while (cursor < clean.length) {
    const idx = clean.indexOf(needle, cursor);
    if (idx === -1) break;
    spans.push({ start: idx, end: idx + needle.length, replacement });
    cursor = idx + needle.length;
  }
  return replaceSpansWithBoundaries(clean, boundaries, spans);
}

/** Strips ANSI escapes and control characters without normalizing format/default-ignorable characters. */
export function stripControlChars(text: string): string {
  return normalizeWithBoundaries(text, false).clean;
}
/** Strips ANSI escapes, control chars, and format/default-ignorable characters for safe display or key matching. */
export function sanitizeForDisplay(text: string): string {
  return normalizeWithBoundaries(text, true).clean;
}

// Section 2: Unified Key Classifier & Stage 4 Object/Error Redactor
function matchHeaderSuffixStart(
  clean: string,
  boundaries: Uint8Array,
  runStart: number,
  runEnd: number,
): number {
  const runLen = runEnd - runStart;
  for (const header of HEADER_NAMES) {
    const hLen = header.length;
    if (runLen < hLen) continue;
    const hStart = runEnd - hLen;
    const prev = hStart === runStart ? 0x2d : clean.charCodeAt(hStart - 1);
    const camel = isAsciiUpper(clean.charCodeAt(hStart)) && !isAsciiUpper(prev);
    if (getBoundary(boundaries, hStart) === 0 && prev !== 0x2d && prev !== 0x5f && !camel) continue;
    let matched = true;
    for (let k = 0; k < hLen; k += 1) {
      const ch = clean.charCodeAt(hStart + k);
      if ((isAsciiUpper(ch) ? ch | 0x20 : ch) !== header.charCodeAt(k)) {
        matched = false;
        break;
      }
    }
    if (matched) return hStart;
  }
  return -1;
}

function hasNonHyphenHeaderBoundary(
  clean: string,
  boundaries: Uint8Array,
  runStart: number,
  runEnd: number,
): boolean {
  const hStart = matchHeaderSuffixStart(clean, boundaries, runStart, runEnd);
  return (
    hStart > runStart &&
    getBoundary(boundaries, hStart) === 0 &&
    !clean.slice(hStart - 1, runEnd).includes("-")
  );
}

function matchSuffixList(
  clean: string,
  runStart: number,
  trimmedEnd: number,
  suffixes: readonly string[],
): number {
  for (const suffix of suffixes) {
    let si = suffix.length - 1;
    let ti = trimmedEnd - 1;
    while (si >= 0) {
      const sc = suffix.charCodeAt(si);
      if (sc === 0x5f) {
        const tc = ti >= runStart ? clean.charCodeAt(ti) : -1;
        if (tc === 0x5f || tc === 0x2d) ti -= 1;
        si -= 1;
        continue;
      }
      if (ti < runStart) break;
      const tc = clean.charCodeAt(ti);
      if ((isAsciiUpper(tc) ? tc | 0x20 : tc) !== sc) break;
      si -= 1;
      ti -= 1;
    }
    if (si < 0) return ti + 1;
  }
  return -1;
}

function classifyIdentRun(
  clean: string,
  boundaries: Uint8Array,
  runStart: number,
  runEnd: number,
): SuffixClassification {
  const headerStart = matchHeaderSuffixStart(clean, boundaries, runStart, runEnd);
  if (headerStart !== -1) return { kind: KEY_KIND_HEADER, matchStart: headerStart };
  let trimmedEnd = runEnd;
  while (trimmedEnd > runStart && isAsciiDigit(clean.charCodeAt(trimmedEnd - 1))) trimmedEnd -= 1;
  const digitCount = runEnd - trimmedEnd;
  if (digitCount === 0 || digitCount > 4) {
    trimmedEnd = runEnd;
  } else if (
    trimmedEnd > runStart &&
    (clean.charCodeAt(trimmedEnd - 1) === 0x5f || clean.charCodeAt(trimmedEnd - 1) === 0x2d)
  ) {
    trimmedEnd -= 1;
  }
  const scalarStart = matchSuffixList(clean, runStart, trimmedEnd, SCALAR_SUFFIXES);
  if (scalarStart !== -1) return { kind: KEY_KIND_SCALAR, matchStart: scalarStart };
  const structStart = matchSuffixList(clean, runStart, trimmedEnd, STRUCTURAL_SUFFIXES);
  return structStart !== -1
    ? { kind: KEY_KIND_STRUCTURAL, matchStart: structStart }
    : NONE_CLASSIFICATION;
}

function hasBooleanPredicatePrefix(clean: string, runStart: number, runEnd: number): boolean {
  let wordEnd = runStart;
  const maxEnd = Math.min(runEnd, runStart + MAX_BOOLEAN_PREDICATE_LEN + 1);
  while (wordEnd < maxEnd && isAsciiLetter(clean.charCodeAt(wordEnd))) {
    if (wordEnd > runStart && isAsciiUpper(clean.charCodeAt(wordEnd))) break;
    wordEnd += 1;
  }
  if (wordEnd === runStart || wordEnd >= runEnd || wordEnd - runStart > MAX_BOOLEAN_PREDICATE_LEN)
    return false;
  const next = clean.charCodeAt(wordEnd);
  if (next !== 0x5f && next !== 0x2d && !isAsciiUpper(next)) return false;
  return Object.hasOwn(BOOLEAN_PREDICATE_PREFIXES, clean.slice(runStart, wordEnd).toLowerCase());
}

/** Lowercases `key` and strips `_` and `-` for uniform key comparisons. */
export function canonicalizeKey(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}
/** Runs {@link sanitizeForDisplay} before {@link canonicalizeKey} to defeat invisible-char key smuggling. */
export function canonicalizeSecurityKey(key: string): string {
  return canonicalizeKey(sanitizeForDisplay(key));
}
function normalizeAlphaNum(clean: string): string {
  return clean.toLowerCase().replace(/[^a-z0-9]/g, "");
}
function isSecretLikeNormalized(normalized: string): boolean {
  return (
    Object.hasOwn(FORBIDDEN_CONFIG_SECRET_KEYS, normalized) ||
    SECRET_LIKE_WORDS.some((w) => normalized.includes(w))
  );
}

function identRunEnd(clean: string, start: number): number {
  let p = start;
  while (p < clean.length && isIdentChar(clean.charCodeAt(p))) p += 1;
  return p;
}

// Replaces 3-segment `eyJ` JWT shapes with spaces in O(K) without calling scrubSecretStrings.
function stripJwtTokensToSpace(clean: string, boundaries: Uint8Array): string {
  const len = clean.length;
  if (len < 25 || !clean.includes("eyJ")) return clean;
  let out = "";
  let copied = 0;
  let p = 0;
  while (p + 25 <= len) {
    const hit = clean.indexOf("eyJ", p);
    if (hit === -1 || hit + 25 > len) break;
    if (hit > 0 && isIdentChar(clean.charCodeAt(hit - 1)) && getBoundary(boundaries, hit) === 0) {
      p = hit + 3;
      continue;
    }
    const seg1End = identRunEnd(clean, hit);
    if (seg1End - hit < 11 || seg1End >= len || clean.charCodeAt(seg1End) !== 0x2e) {
      p = seg1End;
      continue;
    }
    const seg2Start = seg1End + 1;
    const seg2End = identRunEnd(clean, seg2Start);
    if (seg2End - seg2Start < 8 || seg2End >= len || clean.charCodeAt(seg2End) !== 0x2e) {
      p = seg2Start;
      continue;
    }
    const seg3End = identRunEnd(clean, seg2End + 1);
    if (seg3End - (seg2End + 1) < 4) {
      p = seg2Start;
      continue;
    }
    out += `${clean.slice(copied, hit)} `;
    copied = seg3End;
    p = seg3End;
  }
  return copied === 0 ? clean : out + clean.slice(copied);
}

function trailingIdentRun(clean: string): { readonly start: number; readonly end: number } {
  let end = clean.length;
  while (end > 0 && !isIdentChar(clean.charCodeAt(end - 1))) end -= 1;
  let start = end;
  while (start > 0 && isIdentChar(clean.charCodeAt(start - 1))) start -= 1;
  return { start, end };
}

interface CleanKeyClassification extends ObjectKeyClassification {
  readonly kind: KeyKind;
  readonly start: number;
  readonly end: number;
}

function classifyCleanKey(clean: string, boundaries: Uint8Array): CleanKeyClassification {
  const inLegacySet = Object.hasOwn(REDACTED_SECRET_KEYS, canonicalizeKey(clean));
  const secretLike = isSecretLikeNormalized(normalizeAlphaNum(clean));
  const { start, end } = trailingIdentRun(clean);
  const kind = start === end ? KEY_KIND_NONE : classifyIdentRun(clean, boundaries, start, end).kind;
  const prefixSecretLike =
    start > 0 && isSecretLikeNormalized(normalizeAlphaNum(clean.slice(0, start)));
  return {
    isRedactedOutput: inLegacySet || kind !== KEY_KIND_NONE || secretLike,
    isStructuralOnly: kind === KEY_KIND_STRUCTURAL && !inLegacySet && !prefixSecretLike,
    kind,
    start,
    end,
  };
}

function classifyObjectKey(rawKey: string): ObjectKeyClassification {
  const { clean, boundaries } = normalizeWithBoundaries(rawKey, true);
  return classifyCleanKey(clean, boundaries);
}

// Normalizes rawKey BEFORE checking `eyJ` so format chars inside `eyJ` cannot bypass (A-3).
function trailingRunBehindMarkers(rawKey: string): {
  readonly kind: KeyKind;
  readonly clean: string;
  readonly boundaries: Uint8Array;
  readonly start: number;
  readonly end: number;
} {
  const norm0 = normalizeWithBoundaries(rawKey, true);
  const stripped = stripJwtTokensToSpace(norm0.clean, norm0.boundaries).replace(
    REDACTION_MARKER_GLOBAL_RE,
    " ",
  );
  const { clean, boundaries } =
    stripped === norm0.clean ? norm0 : normalizeWithBoundaries(stripped, true);
  const { start, end } = trailingIdentRun(clean);
  const kind = start === end ? KEY_KIND_NONE : classifyIdentRun(clean, boundaries, start, end).kind;
  return { kind, clean, boundaries, start, end };
}

function classifyMarkedKey(rawKey: string): ObjectKeyClassification {
  const cls = classifyObjectKey(stripRedactionMarkers(rawKey));
  if (cls.isRedactedOutput) return cls;
  const norm0 = normalizeWithBoundaries(rawKey, true);
  if (!norm0.clean.includes("[") && !norm0.clean.includes("eyJ")) return cls;
  const { kind } = trailingRunBehindMarkers(rawKey);
  return kind === KEY_KIND_NONE
    ? cls
    : { isRedactedOutput: true, isStructuralOnly: kind === KEY_KIND_STRUCTURAL };
}

function isStrongerKeyClass(
  candidate: ObjectKeyClassification,
  current: ObjectKeyClassification | null,
): boolean {
  if (!candidate.isRedactedOutput) return false;
  if (current === null || !current.isRedactedOutput) return true;
  return current.isStructuralOnly && !candidate.isStructuralOnly;
}

function hasInlineSecretKeyRun(clean: string, boundaries: Uint8Array): boolean {
  let p = 0;
  while (p < clean.length) {
    if (!isIdentChar(clean.charCodeAt(p))) {
      p += 1;
      continue;
    }
    const q = identRunEnd(clean, p);
    if (classifyIdentRun(clean, boundaries, p, q).kind !== KEY_KIND_NONE) return true;
    p = q;
  }
  return false;
}

function classifyJsonFieldFromClean(clean: string, boundaries: Uint8Array): number {
  const len = clean.length;
  if (len === 0) return FIELD_NONE;
  const { isRedactedOutput, isStructuralOnly, kind, start, end } = classifyCleanKey(
    clean,
    boundaries,
  );
  if (!isRedactedOutput && !hasInlineSecretKeyRun(clean, boundaries)) return FIELD_NONE;
  if (isStructuralOnly) return FIELD_DIRECT_STRUCTURAL;
  if (
    hasBooleanPredicatePrefix(clean, 0, len) &&
    (kind !== KEY_KIND_HEADER || hasNonHyphenHeaderBoundary(clean, boundaries, start, end))
  ) {
    return FIELD_DIRECT_BOOL_PRED;
  }
  return FIELD_DIRECT_SECRET;
}

function classifyDecodedJsonKey(decoded: string, rawContent: string | null): number {
  const norm = normalizeWithBoundaries(stripRedactionMarkers(decoded), true);
  if (norm.clean === "name" || norm.clean === "key") return FIELD_NAME_KEY;
  if (norm.clean === "value") return FIELD_VALUE;
  const direct = classifyJsonFieldFromClean(norm.clean, norm.boundaries);
  if (direct !== FIELD_NONE) return direct;
  if (norm.clean.includes("[") || norm.clean.includes("eyJ")) {
    const run = trailingRunBehindMarkers(decoded);
    if (run.kind !== KEY_KIND_NONE) {
      if (run.kind === KEY_KIND_STRUCTURAL) return FIELD_DIRECT_STRUCTURAL;
      const isPred =
        hasBooleanPredicatePrefix(run.clean, 0, run.end) &&
        (run.kind !== KEY_KIND_HEADER ||
          hasNonHyphenHeaderBoundary(run.clean, run.boundaries, run.start, run.end));
      return isPred ? FIELD_DIRECT_BOOL_PRED : FIELD_DIRECT_SECRET;
    }
  }
  if (rawContent !== null && rawContent.includes("\\")) {
    const restored = restoreSplitKeywords(stripRedactionMarkers(decoded));
    if (restored.clean.includes("\x80")) {
      const cleanRestored = normalizeWithBoundaries(restored.clean.replaceAll("\x80", " "), true);
      const fromRestored = classifyJsonFieldFromClean(
        cleanRestored.clean,
        cleanRestored.boundaries,
      );
      if (fromRestored !== FIELD_NONE) return fromRestored;
    }
    const rawNorm = normalizeWithBoundaries(
      stripRedactionMarkers(rawContent).replaceAll("\\", " "),
      true,
    );
    return classifyJsonFieldFromClean(rawNorm.clean, rawNorm.boundaries);
  }
  return FIELD_NONE;
}

/** Returns `true` when `key` matches any secret-like token or forbidden config key after display sanitization. */
export function isSecretLikeKey(key: string): boolean {
  return isSecretLikeNormalized(normalizeAlphaNum(sanitizeForDisplay(key)));
}
/** Returns `true` when `key` should be redacted in outbound structured output. */
export function isRedactedOutputKey(key: string): boolean {
  return classifyObjectKey(key).isRedactedOutput;
}
/** Narrows `value` to a non-array object whose prototype is `Object.prototype` or `null`. */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function resolveCollidedKey(
  rawKey: string,
  base: string,
  reserved: ReadonlySet<string>,
  outMap: ReadonlyMap<string, unknown>,
  cursors: Map<string, number>,
): string {
  if (base === rawKey) return rawKey;
  if (!reserved.has(base) && !outMap.has(base)) return base;
  let n = cursors.get(base) ?? 2;
  while (reserved.has(`${base}#${n}`) || outMap.has(`${base}#${n}`)) n += 1;
  cursors.set(base, n + 1);
  return `${base}#${n}`;
}

// Redaction can rewrite a key; honor whichever form is more secret so a second pass agrees with the first.
function classifyShownKey(rawKey: string, shown: string): ObjectKeyClassification {
  const raw = classifyMarkedKey(rawKey);
  if (shown === rawKey) return raw;
  const cls = classifyMarkedKey(shown);
  return isStrongerKeyClass(cls, raw) ? cls : raw;
}

function shouldRedactEntry(
  rawKey: string,
  base: string,
  entryVal: unknown,
  siblingClass: ObjectKeyClassification | null,
  isSecretKey: (key: string) => boolean,
): boolean {
  const isNumOrBool = typeof entryVal === "number" || typeof entryVal === "boolean";
  if (typeof entryVal === "boolean" && hasBooleanPredicatePrefix(base, 0, base.length))
    return false;
  const cleanKey = stripRedactionMarkers(rawKey);
  let redactByKey = false;
  if (isSecretKey === isRedactedOutputKey) {
    const cls = classifyShownKey(rawKey, base);
    redactByKey = cls.isRedactedOutput && !(isNumOrBool && cls.isStructuralOnly);
  } else if (isSecretKey(cleanKey)) {
    redactByKey = !(isNumOrBool && classifyObjectKey(cleanKey).isStructuralOnly);
  }
  if (redactByKey || siblingClass === null || base !== "value") return redactByKey;
  if (entryVal === null || entryVal === undefined) return false;
  return !(isNumOrBool && siblingClass.isStructuralOnly);
}

function redactValue(
  value: unknown,
  depth: number,
  maxDepth: number,
  isSecretKey: (key: string) => boolean,
): unknown {
  if (typeof value === "string") return scrubSecretStrings(value);
  if (value === null || typeof value !== "object") return value;
  if (depth >= maxDepth) return TRUNCATED_DEPTH_MARKER;
  if (Array.isArray(value))
    return value.map((item) => redactValue(item, depth + 1, maxDepth, isSecretKey));
  if (!isPlainObject(value)) return REDACTED_NON_PLAIN_OBJECT;

  const rawEntries = Object.entries(value);
  const displayedKeys = rawEntries.map(([rawKey]) => scrubSecretStrings(rawKey));
  const reserved = new Set<string>();
  let siblingClass: ObjectKeyClassification | null = null;
  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i];
    if (entry === undefined) continue;
    const rawKey = entry[0];
    const displayed = displayedKeys[i] ?? rawKey;
    if (displayed === rawKey) reserved.add(rawKey);
    if ((displayed === "name" || displayed === "key") && typeof entry[1] === "string") {
      const cls = classifyShownKey(entry[1], scrubSecretStrings(entry[1]));
      const candidate = cls.isRedactedOutput
        ? cls
        : isSecretKey !== isRedactedOutputKey && isSecretKey(stripRedactionMarkers(entry[1]))
          ? { isRedactedOutput: true, isStructuralOnly: cls.isStructuralOnly }
          : null;
      if (candidate !== null && isStrongerKeyClass(candidate, siblingClass))
        siblingClass = candidate;
    }
  }

  const outMap = new Map<string, unknown>();
  const cursors = new Map<string, number>();
  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i];
    if (entry === undefined) continue;
    const base = displayedKeys[i] ?? entry[0];
    const finalKey = resolveCollidedKey(entry[0], base, reserved, outMap, cursors);
    const redact = shouldRedactEntry(entry[0], base, entry[1], siblingClass, isSecretKey);
    outMap.set(
      finalKey,
      redact ? REDACTED_VALUE : redactValue(entry[1], depth + 1, maxDepth, isSecretKey),
    );
  }
  return Object.fromEntries(outMap);
}

/** Prototype-safe recursive redactor for objects/arrays bounded by `maxDepth` (default {@link MAX_REDACT_DEPTH}). */
export function redactCosmosSecretObject(
  value: unknown,
  maxDepth = MAX_REDACT_DEPTH,
  isSecretKey: (key: string) => boolean = isRedactedOutputKey,
): unknown {
  return redactValue(value, 0, maxDepth, isSecretKey);
}

/** Redacts embedded secret string values while leaving object keys unredacted (up to {@link MAX_REDACT_DEPTH}). */
export function redactSecretLeaves(value: unknown): unknown {
  return redactValue(value, 0, MAX_REDACT_DEPTH, () => false);
}

/** Scrubs `accessToken` (before and after normalization) and embedded secrets, collapses whitespace, and caps output at {@link MAX_ERROR_SNIPPET_CHARS} chars. */
export function sanitizeErrorSnippet(raw: string, accessToken?: string): string {
  const firstPass = accessToken ? raw.replaceAll(accessToken, REDACTED_VALUE) : raw;
  const normalized = normalizeWithBoundaries(firstPass, true);
  const secondPass = accessToken
    ? replaceLiteralWithBoundaries(
        normalized.clean,
        normalized.boundaries,
        accessToken,
        REDACTED_VALUE,
      )
    : normalized;
  const scrubbed = scrubNormalizedText(secondPass.clean, secondPass.boundaries, false, 0, false)
    .replace(/\s+/g, " ")
    .trim();
  return scrubbed.length <= MAX_ERROR_SNIPPET_CHARS
    ? scrubbed
    : `${sliceSafeUtf16(scrubbed, MAX_ERROR_SNIPPET_CHARS - 3)}...`;
}

/** Extracts and sanitizes an error message via {@link sanitizeErrorSnippet}, falling back to `"Unknown Cosmos error."`. */
export function sanitizeCosmosErrorMessage(err: unknown): string {
  const cleaned = sanitizeErrorSnippet(err instanceof Error ? err.message : String(err));
  return cleaned.length > 0 ? cleaned : "Unknown Cosmos error.";
}

// Section 3: Stage 1 PEM & Clamped URL Authority Scanners
function findPemSpans(input: string): TextSpan[] {
  const spans: TextSpan[] = [];
  let cursor = 0;
  while (cursor < input.length) {
    const start = input.indexOf(PEM_BEGIN_MARKER, cursor);
    if (start === -1) break;
    const beginEnd = input.indexOf(PEM_TRAILER, start + PEM_BEGIN_MARKER.length);
    const endStart =
      beginEnd === -1 ? -1 : input.indexOf(PEM_END_MARKER, beginEnd + PEM_TRAILER.length);
    const endClose =
      endStart === -1 ? -1 : input.indexOf(PEM_TRAILER, endStart + PEM_END_MARKER.length);
    if (endClose === -1) {
      spans.push({ start, end: input.length, replacement: REDACTED_SECRET_MARKER });
      break;
    }
    const end = endClose + PEM_TRAILER.length;
    spans.push({ start, end, replacement: REDACTED_SECRET_MARKER });
    cursor = end;
  }
  return spans;
}

function computeHostRedactEnd(
  text: string,
  len: number,
  authStart: number,
  hostEnd: number,
  firstColon: number,
  isHttp: boolean,
): number {
  if (firstColon !== -1 && firstColon < hostEnd) {
    const afterColon = text.slice(firstColon + 1, hostEnd);
    return afterColon.length === 0 || /^\d{1,5}[:.]?$/.test(afterColon) ? -1 : hostEnd;
  }
  if (!isHttp) return -1;
  let bareEnd = hostEnd;
  let hasEllipsis = false;
  while (bareEnd > authStart) {
    if (text.charCodeAt(bareEnd - 1) === 0x2026) {
      hasEllipsis = true;
      bareEnd -= 1;
    } else if (bareEnd - authStart >= 3 && text.startsWith("...", bareEnd - 3)) {
      hasEllipsis = true;
      bareEnd -= 3;
    } else {
      break;
    }
  }
  if (!hasEllipsis && hostEnd !== len) return -1;
  const bareHost = text.slice(authStart, bareEnd);
  return bareHost.length > 0 && bareHost.toLowerCase() !== "localhost" && !bareHost.includes(".")
    ? hostEnd
    : -1;
}

function parseUrlAuthorityAt(
  text: string,
  sepIdx: number,
  truncatedTail = false,
): UrlAuthorityInfo | null {
  const len = text.length;
  if (
    sepIdx < 0 ||
    sepIdx + 2 >= len ||
    text.charCodeAt(sepIdx) !== 0x3a ||
    text.charCodeAt(sepIdx + 1) !== 0x2f ||
    text.charCodeAt(sepIdx + 2) !== 0x2f
  ) {
    return null;
  }
  let schemeStart = sepIdx;
  while (schemeStart > 0 && isSchemeBodyChar(text.charCodeAt(schemeStart - 1))) schemeStart -= 1;
  if (schemeStart === sepIdx) return null;
  const isHttp =
    endsWithAsciiCI(text, schemeStart, sepIdx, "http") ||
    endsWithAsciiCI(text, schemeStart, sepIdx, "https");
  const openedWithSingleQuote = schemeStart > 0 && text.charCodeAt(schemeStart - 1) === 0x27;
  const authStart = sepIdx + 3;
  let authEnd = authStart;
  let lastAt = -1;
  let firstColon = -1;
  while (authEnd < len) {
    const ac = text.charCodeAt(authEnd);
    if (
      ac === 0x2f ||
      ac === 0x3f ||
      ac === 0x23 ||
      ac === 0x22 ||
      (openedWithSingleQuote && ac === 0x27) ||
      ac === 0x60 ||
      ac === 0x3c ||
      ac === 0x3e ||
      ac === 0x5c ||
      isSpace(ac)
    )
      break;
    if (
      ac === 0x3a &&
      authEnd + 2 < len &&
      text.charCodeAt(authEnd + 1) === 0x2f &&
      text.charCodeAt(authEnd + 2) === 0x2f
    ) {
      while (authEnd > authStart && isSchemeBodyChar(text.charCodeAt(authEnd - 1))) authEnd -= 1;
      break;
    }
    if (ac === 0x40) lastAt = authEnd;
    else if (ac === 0x3a && firstColon === -1) firstColon = authEnd;
    authEnd += 1;
  }
  if (lastAt !== -1) {
    const hasUserinfo = isHttp ? lastAt >= authStart : firstColon !== -1 && firstColon < lastAt;
    const alreadyRedacted = text.slice(authStart, lastAt) === REDACTED_SECRET_MARKER;
    if (truncatedTail && authEnd === len && authStart < authEnd) {
      const failClosed =
        !alreadyRedacted && (hasUserinfo || (firstColon !== -1 && firstColon < authEnd));
      return { authStart, redactEnd: failClosed ? authEnd : -1 };
    }
    return {
      authStart,
      redactEnd: hasUserinfo && lastAt > authStart && !alreadyRedacted ? lastAt : -1,
    };
  }
  if (authStart < authEnd && text.charCodeAt(authStart) === 0x5b) {
    return {
      authStart,
      redactEnd:
        truncatedTail && authEnd === len && text.charCodeAt(authEnd - 1) !== 0x5d ? authEnd : -1,
    };
  }
  if (truncatedTail && authEnd === len && authStart < authEnd)
    return { authStart, redactEnd: authEnd };
  let hostEnd = authStart;
  while (hostEnd < authEnd) {
    const hc = text.charCodeAt(hostEnd);
    if (hc === 0x2c || hc === 0x3b || hc === 0x29 || hc === 0x5d || hc === 0x7d || hc === 0x2a)
      break;
    hostEnd += 1;
  }
  return {
    authStart,
    redactEnd:
      authStart < hostEnd
        ? computeHostRedactEnd(text, len, authStart, hostEnd, firstColon, isHttp)
        : -1,
  };
}

function collectUrlUserinfoSpans(text: string, truncatedTail: boolean): RedactionSpan[] {
  const spans: RedactionSpan[] = [];
  let u = text.indexOf("://");
  while (u !== -1) {
    const auth = parseUrlAuthorityAt(text, u, truncatedTail);
    if (auth !== null && auth.redactEnd !== -1) {
      spans.push({ start: auth.authStart, end: auth.redactEnd, text: REDACTED_SECRET_MARKER });
      u = text.indexOf("://", auth.redactEnd);
    } else {
      u = text.indexOf("://", u + 3);
    }
  }
  return spans;
}

function applyFinalUrlUserinfoPass(merged: string, truncatedTail: boolean): string {
  const spans = collectUrlUserinfoSpans(merged, truncatedTail);
  if (spans.length === 0) return merged;
  const out: string[] = [];
  let cursor = 0;
  for (const s of spans) {
    if (s.start > cursor) out.push(merged.slice(cursor, s.start));
    out.push(s.text);
    cursor = s.end;
  }
  if (cursor < merged.length) out.push(merged.slice(cursor));
  return out.join("");
}

// Section 4: Strict RFC 8259 JSON Span Redactor (Zero Backslash Math!)
const ST_OBJ_KEY_OR_END = 0;
const ST_OBJ_KEY = 1;
const ST_OBJ_COLON = 2;
const ST_OBJ_VAL = 3;
const ST_OBJ_COMMA_OR_END = 4;
const ST_ARR_VAL_OR_END = 5;
const ST_ARR_VAL = 6;
const ST_ARR_COMMA_OR_END = 7;

interface JsonStrScan {
  readonly ok: boolean;
  readonly end: number;
  readonly hasEscape: boolean;
  readonly eof: boolean;
  readonly errPos: number;
  readonly escapeStart: number;
}
interface JsonNumScan {
  readonly ok: boolean;
  readonly end: number;
  readonly eof: boolean;
  readonly errPos: number;
}
interface DeferredJsonVal {
  readonly start: number;
  readonly end: number;
  readonly isNumOrBool: boolean;
  readonly isNull: boolean;
  readonly isAlreadyRedacted: boolean;
  readonly spanFrom: number;
  readonly spanTo: number;
}
interface StrictJsonOk {
  readonly ok: true;
  readonly end: number;
  readonly spans: readonly RedactionSpan[];
  readonly hadHeaderKey: boolean;
}
interface StrictJsonFail {
  readonly ok: false;
  readonly errPos: number;
  readonly firstSecretPos: number;
}
interface JsonFrame {
  readonly kind: 0 | 1;
  readonly start: number;
  state: number;
  pendingField: number;
  pendingKeyIsSecret: boolean;
  pendingValSpanFrom: number;
  pairClass: ObjectKeyClassification | null;
  deferredValues: DeferredJsonVal[] | null;
  isSuppressedRoot: boolean;
  isFieldValueRoot: boolean;
}

interface StrictJsonState {
  readonly clean: string;
  readonly boundaries: Uint8Array;
  readonly len: number;
  readonly truncatedTail: boolean;
  readonly depth: number;
  readonly stack: JsonFrame[];
  readonly spans: Array<RedactionSpan | null>;
  suppressDepth: number;
  firstSecretPos: number;
  firstValuePos: number;
  hadHeaderKey: boolean;
  p: number;
}

function skipJsonWs(clean: string, pos: number): number {
  let p = pos;
  while (p < clean.length && isJsonWs(clean.charCodeAt(p))) p += 1;
  return p;
}

function scanStrictJsonString(clean: string, start: number): JsonStrScan {
  const len = clean.length;
  let p = start + 1;
  let hasEscape = false;
  while (p < len) {
    const ch = clean.charCodeAt(p);
    if (ch === 0x22)
      return { ok: true, end: p + 1, hasEscape, eof: false, errPos: -1, escapeStart: -1 };
    if (ch < 0x20) return { ok: false, end: p, hasEscape, eof: false, errPos: p, escapeStart: -1 };
    if (ch !== 0x5c) {
      p += 1;
      continue;
    }
    hasEscape = true;
    if (p + 1 >= len)
      return { ok: false, end: len, hasEscape, eof: true, errPos: p, escapeStart: p };
    const esc = clean.charCodeAt(p + 1);
    if (
      esc === 0x22 ||
      esc === 0x5c ||
      esc === 0x2f ||
      esc === 0x62 ||
      esc === 0x66 ||
      esc === 0x6e ||
      esc === 0x72 ||
      esc === 0x74
    ) {
      p += 2;
      continue;
    }
    if (esc !== 0x75)
      return { ok: false, end: p, hasEscape, eof: false, errPos: p + 1, escapeStart: -1 };
    for (let k = 0; k < 4; k += 1) {
      if (p + 2 + k >= len)
        return { ok: false, end: len, hasEscape, eof: true, errPos: p, escapeStart: p };
      if (!isHexDigit(clean.charCodeAt(p + 2 + k)))
        return { ok: false, end: p, hasEscape, eof: false, errPos: p + 2 + k, escapeStart: -1 };
    }
    p += 6;
  }
  return { ok: false, end: len, hasEscape, eof: true, errPos: len, escapeStart: -1 };
}

function scanStrictJsonNumber(clean: string, start: number): JsonNumScan {
  const len = clean.length;
  let p = start < len && clean.charCodeAt(start) === 0x2d ? start + 1 : start;
  if (p >= len) return { ok: false, end: len, eof: true, errPos: len };
  const first = clean.charCodeAt(p);
  if (first === 0x30) p += 1;
  else if (first >= 0x31 && first <= 0x39) {
    p += 1;
    while (p < len && isAsciiDigit(clean.charCodeAt(p))) p += 1;
  } else {
    return { ok: false, end: p, eof: false, errPos: p };
  }
  if (p < len && clean.charCodeAt(p) === 0x2e) {
    p += 1;
    if (p >= len) return { ok: false, end: len, eof: true, errPos: len };
    if (!isAsciiDigit(clean.charCodeAt(p))) return { ok: false, end: p, eof: false, errPos: p };
    while (p < len && isAsciiDigit(clean.charCodeAt(p))) p += 1;
  }
  if (p < len && (clean.charCodeAt(p) === 0x65 || clean.charCodeAt(p) === 0x45)) {
    p += 1;
    if (p < len && (clean.charCodeAt(p) === 0x2b || clean.charCodeAt(p) === 0x2d)) p += 1;
    if (p >= len) return { ok: false, end: len, eof: true, errPos: len };
    if (!isAsciiDigit(clean.charCodeAt(p))) return { ok: false, end: p, eof: false, errPos: p };
    while (p < len && isAsciiDigit(clean.charCodeAt(p))) p += 1;
  }
  return { ok: true, end: p, eof: false, errPos: -1 };
}

function isRawSingleMarker(clean: string, start: number, end: number): boolean {
  if (end - start < 10 || clean.charCodeAt(start) !== 0x22) return false;
  for (const m of REDACTION_MARKERS) {
    if (end - start === m.length + 2 && clean.startsWith(`"${m}"`, start)) return true;
  }
  return false;
}

function decodeJsonContent(
  clean: string,
  boundaries: Uint8Array,
  from: number,
  to: number,
  hasEscape: boolean,
): string {
  let body = "";
  let copied = from;
  if (boundaries.length > 0) {
    for (
      let p = from;
      p < to;
      p += clean.charCodeAt(p) !== 0x5c ? 1 : clean.charCodeAt(p + 1) === 0x75 ? 6 : 2
    ) {
      const bits = getBoundary(boundaries, p);
      if (bits === 0) continue;
      body += clean.slice(copied, p) + ((bits & BOUNDARY_HARD) !== 0 ? "\u2028" : "\u200b");
      copied = p;
    }
  }
  body += clean.slice(copied, to);
  return hasEscape ? (JSON.parse(`"${body}"`) as string) : body;
}

// JSON decodes the first letter of an unescaped `\bearer`, `\token` or `\routing_key` to a control char. C1 0x80 marks it: normalized text never holds one.
const SPLIT_KEYWORD_RE = /\t(?=oken)|e(?=arer)|o(?=uting[_-]?key)/gi;
function restoreSplitKeywords(decoded: string): NormalizedText {
  const { clean, boundaries } = normalizeWithBoundaries(decoded, true);
  const hasB = decoded.includes("\b");
  const hasR = decoded.includes("\r");
  const spans: TextSpan[] = [];
  if (hasB || hasR || clean.includes("\t")) {
    for (const m of clean.matchAll(SPLIT_KEYWORD_RE)) {
      const start = m.index;
      const isTab = m[0] === "\t";
      const isB = (m[0].charCodeAt(0) | 0x20) === 0x65;
      if (!isTab && (getBoundary(boundaries, start) === 0 || !(isB ? hasB : hasR))) continue;
      spans.push({
        start,
        end: start + 1,
        replacement: isTab ? "\x80t" : `\x80${isB ? "b" : "r"}${m[0]}`,
      });
    }
  }
  return replaceSpansWithBoundaries(clean, boundaries, spans);
}
const JSON_ITEM_START_RE = /["'{[]|u00(?:22|27|5b|7b)/iy;
// Skips whitespace, backslash runs and escaped-newline text such as \n.
function skipLooseWs(clean: string, pos: number): number {
  let p = pos;
  while (p < clean.length) {
    const ch = clean.charCodeAt(p);
    if (ch !== 0x5c && !isSpace(ch)) break;
    p += 1;
    if (ch !== 0x5c) continue;
    const esc = clean.charCodeAt(p);
    if (esc === 0x6e || esc === 0x72 || esc === 0x74) p += 1;
  }
  return p;
}
const LOOSE_MARKER_RE =
  /(?:\\*(["'])\[REDACTED\w*\]\\*\1|\[REDACTED\w*\])(?=[ \t]*(?:[,;}\]\r\n]|\\+[nr]|$))/y;
const LOOSE_LITERAL_RE = /^(?:(null|true|false)|-?\d[\d.]*)(?=[\s,}\]]|$)/;

function scrubJsonStringToken(
  clean: string,
  boundaries: Uint8Array,
  start: number,
  end: number,
  hasEscape: boolean,
  depth: number,
  truncatedTail: boolean,
  isOpenAtEof: boolean,
): string | null {
  if (isRawSingleMarker(clean, start, end)) return null;
  let decoded: string;
  try {
    decoded = decodeJsonContent(
      clean,
      boundaries,
      start + 1,
      isOpenAtEof ? end : end - 1,
      hasEscape,
    );
  } catch {
    return null;
  }
  if (depth >= MAX_JSON_WRAP_DEPTH && decoded.includes('"') && /[{\\]/.test(decoded)) {
    return isOpenAtEof ? `"${REDACTED_SECRET_MARKER}` : `"${REDACTED_SECRET_MARKER}"`;
  }
  const norm = restoreSplitKeywords(decoded);
  const scrubbed = scrubNormalizedText(
    norm.clean,
    norm.boundaries,
    truncatedTail || isOpenAtEof,
    depth + 1,
    true,
  );
  if (scrubbed === norm.clean) return null;
  const reenc = JSON.stringify(
    scrubbed.replace(/\x80([btr]?)/g, (_m, k: string) =>
      k === "b" ? "\b" : k === "t" ? "\t" : k === "r" ? "\r" : "",
    ),
  );
  return isOpenAtEof ? reenc.slice(0, -1) : reenc;
}

function shouldRedactDirectField(
  pendingField: number,
  isNull: boolean,
  isBool: boolean,
  isNum: boolean,
): boolean {
  if (isNull) return false;
  if (pendingField === FIELD_DIRECT_BOOL_PRED && isBool) return false;
  if (pendingField === FIELD_DIRECT_STRUCTURAL && (isNum || isBool)) return false;
  return (
    pendingField === FIELD_DIRECT_SECRET ||
    pendingField === FIELD_DIRECT_BOOL_PRED ||
    pendingField === FIELD_DIRECT_STRUCTURAL
  );
}

function shouldRedactDeferredVal(
  dv: DeferredJsonVal,
  pairClass: ObjectKeyClassification | null,
  forceFailClosed: boolean,
): boolean {
  if (dv.isNull || dv.isAlreadyRedacted) return false;
  if (forceFailClosed) return true;
  return (
    pairClass !== null &&
    pairClass.isRedactedOutput &&
    !(dv.isNumOrBool && pairClass.isStructuralOnly)
  );
}

function supersedeSpans(
  spans: Array<RedactionSpan | null>,
  from: number,
  to: number,
  start: number,
  end: number,
): void {
  let k = from;
  while (k < to) {
    const next = spans[k]?.coverTo ?? k + 1;
    spans[k] = null;
    k = next;
  }
  spans[from] = { start, end, text: `"${REDACTED_VALUE}"`, coverTo: Math.max(from + 1, to) };
}

function flushDeferredValues(
  frame: JsonFrame,
  spans: Array<RedactionSpan | null>,
  forceFailClosed: boolean,
): void {
  const list = frame.deferredValues;
  if (list === null) return;
  frame.deferredValues = null;
  for (const dv of list) {
    if (!shouldRedactDeferredVal(dv, frame.pairClass, forceFailClosed)) continue;
    supersedeSpans(spans, dv.spanFrom, dv.spanTo, dv.start, dv.end);
  }
}

function isObjectValueDone(
  frame: JsonFrame,
  valStart: number,
  valEnd: number,
  isNull: boolean,
  isBool: boolean,
  isNum: boolean,
  valSpanFrom: number,
  spans: Array<RedactionSpan | null>,
): void {
  if (frame.pendingKeyIsSecret) {
    if (shouldRedactDirectField(frame.pendingField, isNull, isBool, isNum)) {
      supersedeSpans(spans, valSpanFrom, spans.length, valStart, valEnd);
    }
  } else if (frame.pendingField === FIELD_VALUE) {
    if (spans.length === valSpanFrom) spans.push(null);
    const dv: DeferredJsonVal = {
      start: valStart,
      end: valEnd,
      isNumOrBool: isBool || isNum,
      isNull,
      isAlreadyRedacted: false,
      spanFrom: valSpanFrom,
      spanTo: spans.length,
    };
    if (frame.pairClass !== null && shouldRedactDeferredVal(dv, frame.pairClass, false)) {
      supersedeSpans(spans, dv.spanFrom, dv.spanTo, valStart, valEnd);
    } else if (
      !isNull &&
      (frame.pairClass === null || (dv.isNumOrBool && frame.pairClass.isStructuralOnly))
    ) {
      // Keep structural-only numeric/boolean deferred values in case a stronger sibling or EOF cut arrives.
      (frame.deferredValues ??= []).push(dv);
    }
  }
  frame.pendingField = FIELD_NONE;
  frame.pendingKeyIsSecret = false;
  frame.state = ST_OBJ_COMMA_OR_END;
}

function classifyPairName(decoded: string, rawContent: string | null): ObjectKeyClassification {
  const cls = classifyMarkedKey(decoded);
  if (cls.isRedactedOutput || rawContent === null || !rawContent.includes("\\")) return cls;
  const field = classifyDecodedJsonKey(decoded, rawContent);
  if (field === FIELD_DIRECT_STRUCTURAL) return { isRedactedOutput: true, isStructuralOnly: true };
  if (field === FIELD_DIRECT_SECRET || field === FIELD_DIRECT_BOOL_PRED)
    return { isRedactedOutput: true, isStructuralOnly: false };
  return cls;
}

function isStringifiedJsonLead(clean: string, pos: number): boolean {
  if (pos + 1 >= clean.length) return false;
  const ch = clean.charCodeAt(pos + 1);
  return ch === 0x7b || ch === 0x5b || ch === 0x5c || ch === 0x22;
}

function isEmbeddedJsonString(raw: string): boolean {
  return /\\u[0-9a-f]{4}/i.test(raw) || (raw.includes("{") && raw.includes('\\"'));
}

function matchLiteralAt(clean: string, pos: number, literal: string): JsonNumScan {
  for (let k = 0; k < literal.length; k += 1) {
    if (pos + k >= clean.length)
      return { ok: false, end: clean.length, eof: true, errPos: clean.length };
    if (clean.charCodeAt(pos + k) !== literal.charCodeAt(k))
      return { ok: false, end: pos + k, eof: false, errPos: pos + k };
  }
  return { ok: true, end: pos + literal.length, eof: false, errPos: -1 };
}

function finishTruncatedContainer(st: StrictJsonState): StrictJsonOk {
  let cutIdx = -1;
  for (let idx = 0; idx < st.stack.length; idx += 1) {
    const f = st.stack[idx];
    if (f !== undefined && (f.isSuppressedRoot || f.isFieldValueRoot)) {
      cutIdx = idx;
      break;
    }
  }
  const cutFrame = cutIdx !== -1 ? st.stack[cutIdx] : undefined;
  const flushLimit = cutIdx !== -1 ? cutIdx : st.stack.length;
  if (cutFrame !== undefined) st.spans.length = cutFrame.pendingValSpanFrom;
  // Always fail closed on deferred values in still-open pre-clipped objects (R3-3).
  for (let idx = 0; idx < flushLimit; idx += 1) {
    const f = st.stack[idx];
    if (f !== undefined && f.kind === 0) flushDeferredValues(f, st.spans, true);
  }
  if (cutFrame !== undefined) {
    st.spans.push({ start: cutFrame.start, end: st.len, text: `"${REDACTED_VALUE}"` });
  }
  const out: RedactionSpan[] = [];
  for (const s of st.spans) {
    if (s !== null) out.push(s);
  }
  return { ok: true, end: st.len, spans: out, hadHeaderKey: st.hadHeaderKey };
}

function jsonFail(st: StrictJsonState, errPos: number): StrictJsonFail {
  const { firstSecretPos: s, firstValuePos: v } = st;
  return { ok: false, errPos, firstSecretPos: s !== -1 && v !== -1 ? Math.min(s, v) : s };
}

function closeJsonFrame(st: StrictJsonState): void {
  const closed = st.stack.pop();
  st.p += 1;
  if (closed === undefined) return;
  if (closed.isSuppressedRoot) {
    st.suppressDepth -= 1;
    if (st.suppressDepth === 0) {
      st.spans.push({ start: closed.start, end: st.p, text: `"${REDACTED_VALUE}"` });
      const parent = st.stack[st.stack.length - 1];
      if (parent !== undefined) {
        parent.pendingField = FIELD_NONE;
        parent.pendingKeyIsSecret = false;
        parent.state = parent.kind === 0 ? ST_OBJ_COMMA_OR_END : ST_ARR_COMMA_OR_END;
      }
    }
    return;
  }
  const parent = st.stack[st.stack.length - 1];
  if (parent === undefined) return;
  if (st.suppressDepth > 0) {
    parent.state = parent.kind === 0 ? ST_OBJ_COMMA_OR_END : ST_ARR_COMMA_OR_END;
  } else if (parent.kind === 0) {
    isObjectValueDone(
      parent,
      closed.start,
      st.p,
      false,
      false,
      false,
      closed.pendingValSpanFrom,
      st.spans,
    );
  } else {
    parent.state = ST_ARR_COMMA_OR_END;
  }
}

function handleJsonObjKey(
  st: StrictJsonState,
  top: JsonFrame,
  ch: number,
): StrictJsonOk | StrictJsonFail | null {
  if (ch === 0x7d && top.state === ST_OBJ_KEY_OR_END) {
    if (st.suppressDepth === 0) flushDeferredValues(top, st.spans, false);
    closeJsonFrame(st);
    return null;
  }
  if (ch !== 0x22) return jsonFail(st, st.p);
  const keyStr = scanStrictJsonString(st.clean, st.p);
  if (!keyStr.ok) {
    if (!st.truncatedTail || !keyStr.eof) return jsonFail(st, keyStr.errPos);
    if (st.suppressDepth === 0) {
      const cutEnd = keyStr.escapeStart !== -1 ? keyStr.escapeStart : st.len;
      const rep = scrubJsonStringToken(
        st.clean,
        st.boundaries,
        st.p,
        cutEnd,
        keyStr.hasEscape,
        st.depth,
        true,
        true,
      );
      if (rep !== null) st.spans.push({ start: st.p, end: st.len, text: rep });
    }
    return finishTruncatedContainer(st);
  }
  if (st.suppressDepth === 0) {
    const decoded = decodeJsonContent(
      st.clean,
      st.boundaries,
      st.p + 1,
      keyStr.end - 1,
      keyStr.hasEscape,
    );
    const rawContent = keyStr.hasEscape ? st.clean.slice(st.p + 1, keyStr.end - 1) : null;
    const keyRep = scrubJsonStringToken(
      st.clean,
      st.boundaries,
      st.p,
      keyStr.end,
      keyStr.hasEscape,
      st.depth,
      false,
      false,
    );
    let field = classifyDecodedJsonKey(decoded, rawContent);
    if (keyRep !== null) {
      const shown = classifyDecodedJsonKey(JSON.parse(keyRep) as string, keyRep.slice(1, -1));
      if (field === FIELD_NONE || shown === FIELD_DIRECT_SECRET) field = shown;
    }
    top.pendingField = field;
    top.pendingKeyIsSecret =
      field === FIELD_DIRECT_SECRET ||
      field === FIELD_DIRECT_BOOL_PRED ||
      field === FIELD_DIRECT_STRUCTURAL;
    if (field === FIELD_VALUE && st.firstValuePos === -1) st.firstValuePos = st.p;
    if (top.pendingKeyIsSecret) {
      if (st.firstSecretPos === -1) st.firstSecretPos = st.p;
      const normKey = normalizeWithBoundaries(stripRedactionMarkers(decoded), true);
      const { start: kStart, end: kEnd } = trailingIdentRun(normKey.clean);
      if (
        kStart < kEnd &&
        classifyIdentRun(normKey.clean, normKey.boundaries, kStart, kEnd).kind === KEY_KIND_HEADER
      ) {
        st.hadHeaderKey = true;
      }
    }
    if (keyRep !== null) {
      if (st.firstSecretPos === -1) st.firstSecretPos = st.p;
      st.spans.push({ start: st.p, end: keyStr.end, text: keyRep });
    }
  }
  top.state = ST_OBJ_COLON;
  st.p = keyStr.end;
  return null;
}

function handleTruncatedJsonStringVal(
  st: StrictJsonState,
  top: JsonFrame,
  str: JsonStrScan,
  valSpanFrom: number,
): StrictJsonOk {
  if (st.suppressDepth !== 0) return finishTruncatedContainer(st);
  if (top.kind === 0 && top.pendingKeyIsSecret) {
    st.spans.push({ start: st.p, end: st.len, text: `"${REDACTED_VALUE}` });
    return finishTruncatedContainer(st);
  }
  if (top.kind === 0 && top.pendingField === FIELD_VALUE) {
    if (st.spans.length === valSpanFrom) st.spans.push(null);
    const dv: DeferredJsonVal = {
      start: st.p,
      end: st.len,
      isNumOrBool: false,
      isNull: false,
      isAlreadyRedacted:
        st.len - st.p === REDACTED_VALUE.length + 1 &&
        st.clean.startsWith(REDACTED_VALUE, st.p + 1),
      spanFrom: valSpanFrom,
      spanTo: st.spans.length,
    };
    if (top.pairClass !== null && shouldRedactDeferredVal(dv, top.pairClass, false)) {
      st.spans[dv.spanFrom] = { start: st.p, end: st.len, text: `"${REDACTED_VALUE}` };
    } else {
      (top.deferredValues ??= []).push(dv);
    }
    return finishTruncatedContainer(st);
  }
  const cutEnd = str.escapeStart !== -1 ? str.escapeStart : st.len;
  const rep = scrubJsonStringToken(
    st.clean,
    st.boundaries,
    st.p,
    cutEnd,
    str.hasEscape,
    st.depth,
    true,
    true,
  );
  if (rep !== null) st.spans.push({ start: st.p, end: st.len, text: rep });
  return finishTruncatedContainer(st);
}

function recordJsonStringMember(
  st: StrictJsonState,
  top: JsonFrame,
  strEnd: number,
  hasEscape: boolean,
  valSpanFrom: number,
): void {
  if (top.kind === 0 && top.pendingKeyIsSecret) {
    if (!isRawSingleMarker(st.clean, st.p, strEnd)) {
      st.spans.push({ start: st.p, end: strEnd, text: `"${REDACTED_VALUE}"` });
    }
    return;
  }
  const rep = scrubJsonStringToken(
    st.clean,
    st.boundaries,
    st.p,
    strEnd,
    hasEscape,
    st.depth,
    false,
    false,
  );
  if (rep !== null) {
    if (st.firstSecretPos === -1) st.firstSecretPos = st.p;
    if (rep.includes(REDACTED_HEADER_MARKER)) st.hadHeaderKey = true;
    st.spans.push({ start: st.p, end: strEnd, text: rep });
  }
  if (top.kind === 0 && top.pendingField === FIELD_NAME_KEY) {
    const raw = st.clean.slice(st.p + 1, strEnd - 1);
    const original = classifyPairName(
      decodeJsonContent(st.clean, st.boundaries, st.p + 1, strEnd - 1, hasEscape),
      hasEscape ? raw : null,
    );
    const shown =
      rep === null
        ? original
        : classifyPairName(JSON.parse(rep) as string, rep.includes("\\") ? rep.slice(1, -1) : null);
    const cls = isStrongerKeyClass(shown, original) ? shown : original;
    if (isStrongerKeyClass(cls, top.pairClass)) top.pairClass = cls;
    if (cls.isRedactedOutput && st.firstSecretPos === -1) st.firstSecretPos = st.p;
  }
  if (top.kind !== 0 || top.pendingField !== FIELD_VALUE) return;
  if (st.spans.length === valSpanFrom) st.spans.push(null);
  const dv: DeferredJsonVal = {
    start: st.p,
    end: strEnd,
    isNumOrBool: false,
    isNull: false,
    isAlreadyRedacted: isRawSingleMarker(st.clean, st.p, strEnd),
    spanFrom: valSpanFrom,
    spanTo: st.spans.length,
  };
  if (top.pairClass !== null && shouldRedactDeferredVal(dv, top.pairClass, false)) {
    supersedeSpans(st.spans, dv.spanFrom, dv.spanTo, st.p, strEnd);
  } else if (top.pairClass === null) {
    (top.deferredValues ??= []).push(dv);
  }
}

function handleJsonStringVal(
  st: StrictJsonState,
  top: JsonFrame,
  valSpanFrom: number,
): StrictJsonOk | StrictJsonFail | null {
  const str = scanStrictJsonString(st.clean, st.p);
  if (!str.ok) {
    if (!st.truncatedTail || !str.eof) {
      if (st.suppressDepth === 0 && st.firstSecretPos === -1 && str.errPos > st.p + 1) {
        const cutEnd = str.escapeStart !== -1 ? str.escapeStart : str.errPos;
        const probe = scrubJsonStringToken(
          st.clean,
          st.boundaries,
          st.p,
          cutEnd,
          str.hasEscape,
          st.depth,
          true,
          true,
        );
        if (probe !== null) st.firstSecretPos = st.p;
      }
      return jsonFail(st, str.errPos);
    }
    return handleTruncatedJsonStringVal(st, top, str, valSpanFrom);
  }
  if (st.suppressDepth === 0) {
    recordJsonStringMember(st, top, str.end, str.hasEscape, valSpanFrom);
    top.pendingField = FIELD_NONE;
    top.pendingKeyIsSecret = false;
  }
  top.state = top.kind === 0 ? ST_OBJ_COMMA_OR_END : ST_ARR_COMMA_OR_END;
  st.p = str.end;
  return null;
}

function handleJsonValue(
  st: StrictJsonState,
  top: JsonFrame,
  ch: number,
): StrictJsonOk | StrictJsonFail | null {
  if (top.state === ST_ARR_VAL_OR_END && ch === 0x5d) {
    closeJsonFrame(st);
    return null;
  }
  const valSpanFrom = st.spans.length;
  if (ch === 0x7b || ch === 0x5b) {
    const startSuppressed = st.suppressDepth === 0 && top.kind === 0 && top.pendingKeyIsSecret;
    const isFieldValueRoot =
      st.suppressDepth === 0 && top.kind === 0 && top.pendingField === FIELD_VALUE;
    if (startSuppressed) st.suppressDepth += 1;
    st.stack.push({
      kind: ch === 0x7b ? 0 : 1,
      start: st.p,
      state: ch === 0x7b ? ST_OBJ_KEY_OR_END : ST_ARR_VAL_OR_END,
      pendingField: FIELD_NONE,
      pendingKeyIsSecret: false,
      pendingValSpanFrom: valSpanFrom,
      pairClass: null,
      deferredValues: null,
      isSuppressedRoot: startSuppressed,
      isFieldValueRoot,
    });
    st.p += 1;
    return null;
  }
  if (ch === 0x22) return handleJsonStringVal(st, top, valSpanFrom);
  if (ch === 0x74 || ch === 0x66 || ch === 0x6e) {
    const m = matchLiteralAt(st.clean, st.p, ch === 0x74 ? "true" : ch === 0x66 ? "false" : "null");
    if (!m.ok) {
      if (!st.truncatedTail || !m.eof) return jsonFail(st, m.errPos);
      const isNull = ch === 0x6e;
      const redactDirect =
        top.pendingKeyIsSecret && shouldRedactDirectField(top.pendingField, isNull, !isNull, false);
      const redactFieldVal = !isNull && top.pendingField === FIELD_VALUE;
      if (st.suppressDepth === 0 && top.kind === 0 && (redactDirect || redactFieldVal)) {
        st.spans.push({ start: st.p, end: st.len, text: `"${REDACTED_VALUE}"` });
      }
      return finishTruncatedContainer(st);
    }
    if (st.suppressDepth === 0 && top.kind === 0)
      isObjectValueDone(top, st.p, m.end, ch === 0x6e, ch !== 0x6e, false, valSpanFrom, st.spans);
    else top.state = top.kind === 0 ? ST_OBJ_COMMA_OR_END : ST_ARR_COMMA_OR_END;
    st.p = m.end;
    return null;
  }
  if (ch === 0x2d || isAsciiDigit(ch)) {
    const num = scanStrictJsonNumber(st.clean, st.p);
    if (!num.ok) {
      if (!st.truncatedTail || !num.eof) return jsonFail(st, num.errPos);
      const redactDirect =
        top.pendingKeyIsSecret && shouldRedactDirectField(top.pendingField, false, false, true);
      if (
        st.suppressDepth === 0 &&
        top.kind === 0 &&
        (redactDirect || top.pendingField === FIELD_VALUE)
      ) {
        st.spans.push({ start: st.p, end: st.len, text: `"${REDACTED_VALUE}"` });
      }
      return finishTruncatedContainer(st);
    }
    if (st.suppressDepth === 0 && top.kind === 0)
      isObjectValueDone(top, st.p, num.end, false, false, true, valSpanFrom, st.spans);
    else top.state = top.kind === 0 ? ST_OBJ_COMMA_OR_END : ST_ARR_COMMA_OR_END;
    st.p = num.end;
    return null;
  }
  return jsonFail(st, st.p);
}

// Flat iterative RFC 8259 JSON parser & redactor. Zero call-stack recursion on `{`/`[`.
function tryStrictJsonAt(
  clean: string,
  boundaries: Uint8Array,
  startPos: number,
  truncatedTail: boolean,
  depth: number,
  atDocStart: boolean,
): StrictJsonOk | StrictJsonFail {
  const len = clean.length;
  const firstCh = clean.charCodeAt(startPos);
  if (firstCh === 0x22) {
    const miss: StrictJsonFail = { ok: false, errPos: startPos + 1, firstSecretPos: -1 };
    const isLead = isStringifiedJsonLead(clean, startPos);
    const str = scanStrictJsonString(clean, startPos);
    if (!str.ok) {
      if (!truncatedTail || !str.eof) {
        return miss;
      }
      const cutEnd = str.escapeStart !== -1 ? str.escapeStart : len;
      if (
        !isLead &&
        !atDocStart &&
        (!str.hasEscape || !isEmbeddedJsonString(clean.slice(startPos + 1, cutEnd)))
      ) {
        return miss;
      }
      const rep = scrubJsonStringToken(
        clean,
        boundaries,
        startPos,
        cutEnd,
        str.hasEscape,
        depth,
        true,
        true,
      );
      return {
        ok: true,
        end: len,
        spans: rep !== null ? [{ start: startPos, end: len, text: rep }] : [],
        hadHeaderKey: false,
      };
    }
    const afterWs = skipJsonWs(clean, str.end);
    const isWholeDoc = atDocStart && afterWs === len;
    if (
      !isLead &&
      !isWholeDoc &&
      (!str.hasEscape || !isEmbeddedJsonString(clean.slice(startPos + 1, str.end - 1)))
    )
      return miss;
    const rep = scrubJsonStringToken(
      clean,
      boundaries,
      startPos,
      str.end,
      str.hasEscape,
      depth,
      false,
      false,
    );
    const nextCh = afterWs < len ? clean.charCodeAt(afterWs) : -1;
    const isKeyLike = nextCh === 0x3a || nextCh === 0x3d;
    if (rep === null && isKeyLike)
      return isLead || isWholeDoc ? { ok: false, errPos: str.end, firstSecretPos: -1 } : miss;
    if (nextCh !== -1) {
      let last = str.end - 2;
      while (last > startPos && isJsonWs(clean.charCodeAt(last))) last -= 1;
      const lastCh = clean.charCodeAt(last);
      const immCh = clean.charCodeAt(str.end);
      const isOpener =
        lastCh === 0x3a ||
        lastCh === 0x3d ||
        lastCh === 0x2c ||
        isIdentChar(immCh) ||
        immCh === 0x5c;
      if (rep === null && (isOpener || !(str.hasEscape || isBareStop(immCh) || immCh === 0x29)))
        return miss;
      if (
        rep !== null &&
        (isOpener || isKeyLike || (isLead && rep.endsWith(`${REDACTED_SECRET_MARKER}"`)))
      ) {
        return { ok: false, errPos: str.end, firstSecretPos: startPos };
      }
    }
    return {
      ok: true,
      end: str.end,
      spans: rep !== null ? [{ start: startPos, end: str.end, text: rep }] : [],
      hadHeaderKey: false,
    };
  }
  if (firstCh !== 0x7b && firstCh !== 0x5b) {
    return { ok: false, errPos: startPos + 1, firstSecretPos: -1 };
  }

  const st: StrictJsonState = {
    clean,
    boundaries,
    len,
    truncatedTail,
    depth,
    suppressDepth: 0,
    firstSecretPos: -1,
    firstValuePos: -1,
    hadHeaderKey: false,
    p: startPos + 1,
    spans: [],
    stack: [
      {
        kind: firstCh === 0x7b ? 0 : 1,
        start: startPos,
        state: firstCh === 0x7b ? ST_OBJ_KEY_OR_END : ST_ARR_VAL_OR_END,
        pendingField: FIELD_NONE,
        pendingKeyIsSecret: false,
        pendingValSpanFrom: 0,
        pairClass: null,
        deferredValues: null,
        isSuppressedRoot: false,
        isFieldValueRoot: false,
      },
    ],
  };

  while (st.stack.length > 0) {
    st.p = skipJsonWs(clean, st.p);
    const top = st.stack[st.stack.length - 1];
    if (top === undefined) break;
    if (st.p >= len) {
      return truncatedTail ? finishTruncatedContainer(st) : jsonFail(st, len);
    }
    const ch = clean.charCodeAt(st.p);
    if (top.state === ST_OBJ_KEY_OR_END || top.state === ST_OBJ_KEY) {
      const res = handleJsonObjKey(st, top, ch);
      if (res !== null) return res;
      continue;
    }
    if (top.state === ST_OBJ_COLON) {
      if (ch !== 0x3a) return jsonFail(st, st.p);
      top.state = ST_OBJ_VAL;
      st.p += 1;
      continue;
    }
    if (top.state === ST_OBJ_COMMA_OR_END || top.state === ST_ARR_COMMA_OR_END) {
      if (ch === 0x2c) {
        top.state = top.kind === 0 ? ST_OBJ_KEY : ST_ARR_VAL;
        st.p += 1;
        continue;
      }
      if (ch === (top.kind === 0 ? 0x7d : 0x5d)) {
        if (st.suppressDepth === 0 && top.kind === 0) flushDeferredValues(top, st.spans, false);
        closeJsonFrame(st);
        continue;
      }
      return jsonFail(st, st.p);
    }
    const res = handleJsonValue(st, top, ch);
    if (res !== null) return res;
  }

  const out: RedactionSpan[] = [];
  for (const s of st.spans) {
    if (s !== null) out.push(s);
  }
  return { ok: true, end: st.p, spans: out, hadHeaderKey: st.hadHeaderKey };
}

// Section 5: Plain-Text Scrubber + Coarse Fail-Closed Rule
function getRunEnd(
  clean: string,
  pos: number,
  memo: Int32Array,
  predicate: (code: number) => boolean,
): number {
  const len = clean.length;
  if (pos >= len) return len;
  const cached = memo[pos];
  if (cached !== undefined && cached !== -1) return cached;
  let end = pos;
  while (end < len) {
    const existing = memo[end];
    if (existing !== undefined && existing !== -1) {
      end = existing;
      break;
    }
    if (!predicate(clean.charCodeAt(end))) break;
    end += 1;
  }
  if (end <= pos + 1) memo[pos] = end;
  else memo.fill(end, pos, end);
  return end;
}

function scanDoubleQuoted(
  clean: string,
  openQuotePos: number,
  openBackslashes: number,
  bsMemo: Int32Array,
  len = clean.length,
): number {
  const mod = 2 * openBackslashes + 2;
  let p = openQuotePos + 1;
  let bs = 0;
  while (p < len) {
    const ch = clean.charCodeAt(p);
    if (ch === 0x5c) {
      const end = getRunEnd(clean, p, bsMemo, (c) => c === 0x5c);
      bs = end - p;
      p = end;
      continue;
    }
    if (ch === 0x22 && bs % mod === openBackslashes) return p + 1;
    bs = 0;
    p += 1;
  }
  return len;
}

function scanSingleQuoted(
  clean: string,
  openQuotePos: number,
  bsMemo: Int32Array,
  len = clean.length,
): number {
  if (openQuotePos + 1 < len && clean.charCodeAt(openQuotePos + 1) === 0x27) {
    if (openQuotePos + 2 >= len || clean.charCodeAt(openQuotePos + 2) !== 0x27)
      return openQuotePos + 2;
  }
  let p = openQuotePos + 1;
  let bs = 0;
  while (p < len) {
    const ch = clean.charCodeAt(p);
    if (ch === 0x5c) {
      const end = getRunEnd(clean, p, bsMemo, (c) => c === 0x5c);
      bs = end - p;
      p = end;
      continue;
    }
    if (ch === 0x27) {
      let q = p;
      while (q < len && clean.charCodeAt(q) === 0x27) q += 1;
      const k = q - p;
      if ((k & 1) === 1 && ((bs & 1) === 0 || k >= 3)) return q;
      bs = 0;
      p = q;
      continue;
    }
    bs = 0;
    p += 1;
  }
  return len;
}

function scanContainer(
  clean: string,
  start: number,
  bsMemo: Int32Array,
): { readonly end: number; readonly completed: boolean } {
  const len = clean.length;
  const open = clean.charCodeAt(start);
  const stack: number[] = [open === 0x7b ? 0x7d : 0x5d];
  let prevNonWs = open;
  let p = start + 1;
  while (p < len && stack.length > 0) {
    const ch = clean.charCodeAt(p);
    if (isSpace(ch)) {
      p += 1;
      continue;
    }
    if (ch === 0x5c) {
      const bsEnd = getRunEnd(clean, p, bsMemo, (c) => c === 0x5c);
      if (bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
        const qEnd = scanDoubleQuoted(clean, bsEnd, bsEnd - p, bsMemo);
        if (qEnd >= len && clean.charCodeAt(len - 1) !== 0x22)
          return { end: len, completed: false };
        prevNonWs = 0x22;
        p = qEnd;
        continue;
      }
      prevNonWs = 0x5c;
      p = bsEnd;
      continue;
    }
    if (ch === 0x22 || (ch === 0x27 && isPrevContainerChar(prevNonWs))) {
      const qEnd =
        ch === 0x22 ? scanDoubleQuoted(clean, p, 0, bsMemo) : scanSingleQuoted(clean, p, bsMemo);
      if (qEnd >= len && clean.charCodeAt(len - 1) !== ch) return { end: len, completed: false };
      prevNonWs = ch;
      p = qEnd;
      continue;
    }
    if (ch === 0x7b || ch === 0x5b) {
      stack.push(ch === 0x7b ? 0x7d : 0x5d);
      if (stack.length > MAX_CONTAINER_DEPTH) return { end: len, completed: false };
    } else if (ch === 0x7d || ch === 0x5d) {
      if (stack[stack.length - 1] !== ch) return { end: len, completed: false };
      stack.pop();
    }
    prevNonWs = ch;
    p += 1;
  }
  return { end: p, completed: stack.length === 0 };
}

function matchSeparatorAt(clean: string, pos: number): string | null {
  if (pos >= clean.length) return null;
  const ch = clean.charCodeAt(pos);
  if (ch === 0x3a) return pos + 1 < clean.length && clean.charCodeAt(pos + 1) === 0x3d ? ":=" : ":";
  if (ch === 0x3d) {
    const next = pos + 1 < clean.length ? clean.charCodeAt(pos + 1) : -1;
    if (next === 0x3e) return "=>";
    return next === 0x3d ? "==" : "=";
  }
  return null;
}

function isRedactionMarkerAt(clean: string, pos: number): number {
  if (pos >= clean.length || clean.charCodeAt(pos) !== 0x5b) return -1;
  for (const m of REDACTION_MARKERS) {
    if (clean.startsWith(m, pos)) return pos + m.length;
  }
  return -1;
}

function matchBearerWord(clean: string, pos: number): boolean {
  return (
    pos + 6 <= clean.length &&
    (clean.charCodeAt(pos) | 0x20) === 0x62 &&
    (clean.charCodeAt(pos + 1) | 0x20) === 0x65 &&
    (clean.charCodeAt(pos + 2) | 0x20) === 0x61 &&
    (clean.charCodeAt(pos + 3) | 0x20) === 0x72 &&
    (clean.charCodeAt(pos + 4) | 0x20) === 0x65 &&
    (clean.charCodeAt(pos + 5) | 0x20) === 0x72
  );
}

function matchBareBoolLen(clean: string, pos: number): number {
  if (
    pos + 4 <= clean.length &&
    (clean.charCodeAt(pos) | 0x20) === 0x74 &&
    (clean.charCodeAt(pos + 1) | 0x20) === 0x72 &&
    (clean.charCodeAt(pos + 2) | 0x20) === 0x75 &&
    (clean.charCodeAt(pos + 3) | 0x20) === 0x65
  )
    return 4;
  if (
    pos + 5 <= clean.length &&
    (clean.charCodeAt(pos) | 0x20) === 0x66 &&
    (clean.charCodeAt(pos + 1) | 0x20) === 0x61 &&
    (clean.charCodeAt(pos + 2) | 0x20) === 0x6c &&
    (clean.charCodeAt(pos + 3) | 0x20) === 0x73 &&
    (clean.charCodeAt(pos + 4) | 0x20) === 0x65
  )
    return 5;
  return 0;
}

interface LineTable {
  readonly start: number[];
  readonly end: number[];
  readonly id: Int32Array;
  readonly first: Int32Array;
  readonly indent: Int32Array;
  readonly dash: Uint8Array;
  readonly endPlain: Int32Array;
  readonly endSeq: Int32Array;
  readonly hasHeaderDelim: Uint8Array;
  readonly yamlPrefixEnd: Int32Array;
  readonly nextContent: Int32Array;
  readonly nextNonBlank: Int32Array;
  readonly suffix: Map<number, YamlSuffixInfo>;
  readonly tags: Map<number, TagChainInfo>;
}

function buildLineTable(
  clean: string,
  boundaries: Uint8Array,
  wsMemo: Int32Array,
  splitHard: boolean,
): LineTable {
  const len = clean.length;
  const start: number[] = [];
  const end: number[] = [];
  const id = new Int32Array(len + 1);
  let lStart = 0;
  let cur = 0;
  for (let i = 0; i <= len; i += 1) {
    if (splitHard && i > lStart && i < len && (getBoundary(boundaries, i) & BOUNDARY_HARD) !== 0) {
      start.push(lStart);
      end.push(i);
      lStart = i;
      cur += 1;
    }
    id[i] = cur;
    if (i < len && clean.charCodeAt(i) === 0x0a) {
      start.push(lStart);
      end.push(i);
      lStart = i + 1;
      cur += 1;
    }
  }
  start.push(lStart);
  end.push(len);

  const n = start.length;
  const first = new Int32Array(n);
  const indent = new Int32Array(n);
  const blank = new Uint8Array(n);
  const comment = new Uint8Array(n);
  const dash = new Uint8Array(n);
  const hasHeaderDelim = new Uint8Array(n);
  const yamlPrefixEnd = new Int32Array(n);
  for (let l = 0; l < n; l += 1) {
    const s = start[l] ?? 0;
    const e = end[l] ?? len;
    let p = s;
    while (p < e && isHorizWs(clean.charCodeAt(p))) p += 1;
    first[l] = p;
    indent[l] = p - s;
    yamlPrefixEnd[l] = p;
    if (getRunEnd(clean, p, wsMemo, isSpace) >= e) {
      blank[l] = 1;
    } else if (clean.charCodeAt(p) === 0x23) {
      comment[l] = 1;
    } else {
      if (clean.charCodeAt(p) === 0x2d && (p + 1 === e || isHorizWs(clean.charCodeAt(p + 1))))
        dash[l] = 1;
      let yp = p;
      while (yp + 1 < e && clean.charCodeAt(yp) === 0x2d && isHorizWs(clean.charCodeAt(yp + 1))) {
        yp += 1;
        while (yp < e && isHorizWs(clean.charCodeAt(yp))) yp += 1;
      }
      yamlPrefixEnd[l] = yp;
      if (!splitHard && (clean.slice(p, e).includes(";") || clean.slice(p, e).includes(",")))
        hasHeaderDelim[l] = 1;
    }
  }

  const nextContent = new Int32Array(n).fill(-1);
  const nextNonBlank = new Int32Array(n).fill(-1);
  let lastContent = -1;
  let lastNonBlank = -1;
  for (let l = n - 1; l >= 0; l -= 1) {
    nextContent[l] = lastContent;
    nextNonBlank[l] = lastNonBlank;
    if (blank[l] === 0) {
      lastNonBlank = l;
      if (comment[l] === 0) lastContent = l;
    }
  }

  const endPlain = new Int32Array(len + 1);
  const endSeq = new Int32Array(len + 1);
  const nextTaller = new Int32Array(n).fill(-1);
  for (let l = n - 1; l >= 0; l -= 1) {
    if (blank[l] === 1) continue;
    const ind = indent[l] ?? 0;
    const s = start[l] ?? 0;
    const e = end[l] ?? len;
    let j = nextNonBlank[l] ?? -1;
    for (let c = 0; c <= ind; c += 1) {
      while (j !== -1 && comment[j] === 1 && (indent[j] ?? 0) <= c) j = nextTaller[j] ?? -1;
      if (j === -1) {
        endPlain[s + c] = e;
        endSeq[s + c] = e;
        continue;
      }
      const jInd = indent[j] ?? 0;
      const cell = (start[j] ?? 0) + c;
      endPlain[s + c] = jInd > c ? (endPlain[cell] ?? e) : e;
      endSeq[s + c] = jInd > c || (jInd === c && dash[j] === 1) ? (endSeq[cell] ?? e) : e;
    }
    nextTaller[l] = j;
  }
  return {
    start,
    end,
    id,
    first,
    indent,
    dash,
    endPlain,
    endSeq,
    hasHeaderDelim,
    yamlPrefixEnd,
    nextContent,
    nextNonBlank,
    suffix: new Map(),
    tags: new Map(),
  };
}

function mergeRedactionSpansLinear(
  clean: string,
  first: readonly RedactionSpan[],
  second: readonly RedactionSpan[],
): string {
  if (first.length === 0 && second.length === 0) return clean;
  const out: string[] = [];
  let outCursor = 0;
  let ai = 0;
  let bi = 0;
  let curStart = -1;
  let curEnd = -1;
  let curText = "";
  while (ai < first.length || bi < second.length) {
    const a = ai < first.length ? first[ai] : undefined;
    const b = bi < second.length ? second[bi] : undefined;
    const next =
      a !== undefined && (b === undefined || a.start < b.start) ? ((ai += 1), a) : ((bi += 1), b);
    if (next === undefined) break;
    if (curStart === -1) {
      curStart = next.start;
      curEnd = next.end;
      curText = next.text;
    } else if (next.start < curEnd) {
      if (curText === "Bearer ") curText = next.text;
      if (next.end > curEnd) curEnd = next.end;
    } else {
      if (curStart > outCursor) out.push(clean.slice(outCursor, curStart));
      out.push(curText);
      outCursor = curEnd;
      curStart = next.start;
      curEnd = next.end;
      curText = next.text;
    }
  }
  if (curStart !== -1) {
    if (curStart > outCursor) out.push(clean.slice(outCursor, curStart));
    out.push(curText);
    outCursor = curEnd;
  }
  if (outCursor < clean.length) out.push(clean.slice(outCursor));
  return out.join("");
}

function scrubNormalizedText(
  clean: string,
  boundaries: Uint8Array,
  truncatedTail: boolean,
  depth: number,
  inJsonQuotes: boolean,
): string {
  const len = clean.length;
  if (len === 0) return clean;
  const hasPem = clean.includes(PEM_BEGIN_MARKER);
  const hasJwtOrBearer =
    (clean.includes("eyJ") && (clean.includes(".") || truncatedTail)) || /bearer/i.test(clean);
  if (
    !hasPem &&
    !hasJwtOrBearer &&
    !clean.includes("{") &&
    !clean.includes("[") &&
    !clean.includes(":") &&
    !clean.includes("=") &&
    !clean.includes("\\u")
  )
    return clean;

  const identMemo = new Int32Array(len).fill(-1);
  const quotedKeyMemo = new Int32Array(len).fill(-1);
  const tagMemo = new Int32Array(len).fill(-1);
  const bsMemo = new Int32Array(len).fill(-1);
  const indicatorMemo = new Int32Array(len).fill(-1);
  const wsMemo = new Int32Array(len).fill(-1);
  const horizWsMemo = new Int32Array(len).fill(-1);
  const eqDelimMemo = new Int32Array(len).fill(-1);

  const prevHard = new Int32Array(len + 1);
  let lastHard = -1;
  for (let i = 0; i <= len; i += 1) {
    if ((getBoundary(boundaries, i) & BOUNDARY_HARD) !== 0) lastHard = i;
    prevHard[i] = lastHard;
  }
  const realLineEnd = new Int32Array(len + 1);
  let curRealEnd = len;
  realLineEnd[len] = len;
  for (let i = len - 1; i >= 0; i -= 1) {
    if (clean.charCodeAt(i) === 0x0a) curRealEnd = i;
    realLineEnd[i] = curRealEnd;
  }

  const lf = buildLineTable(clean, boundaries, wsMemo, false);
  const hard = lastHard === -1 ? lf : buildLineTable(clean, boundaries, wsMemo, true);

  const runEndIdent = (pos: number): number => getRunEnd(clean, pos, identMemo, isIdentChar);
  const runEndQuotedKey = (pos: number): number =>
    getRunEnd(
      clean,
      pos,
      quotedKeyMemo,
      (c) => c !== 0x0a && (isIdentChar(c) || c === 0x2e || c === 0x20),
    );
  const runEndBs = (pos: number): number => getRunEnd(clean, pos, bsMemo, (c) => c === 0x5c);
  const runEndWs = (pos: number): number => getRunEnd(clean, pos, wsMemo, isSpace);
  const runEndHorizWs = (pos: number): number => getRunEnd(clean, pos, horizWsMemo, isHorizWs);
  const runEndEqDelim = (pos: number): number => getRunEnd(clean, pos, eqDelimMemo, isEqRunDelim);

  const isTokenStart = (pos: number): boolean =>
    pos === 0 || getBoundary(boundaries, pos) !== 0 || !isIdentChar(clean.charCodeAt(pos - 1));
  const isBearerStart = (pos: number): boolean =>
    pos === 0 ||
    getBoundary(boundaries, pos) !== 0 ||
    !isIdentChar(clean.charCodeAt(pos - 1)) ||
    clean.charCodeAt(pos - 1) === 0x2d;
  const hasBearerSep = (pos: number): boolean =>
    matchBearerWord(clean, pos) &&
    pos + 6 < len &&
    (isSpace(clean.charCodeAt(pos + 6)) || getBoundary(boundaries, pos + 6) !== 0);
  const bearerHasToken = (pos: number): boolean =>
    hasBearerSep(pos) &&
    runEndWs(pos + 6) < len &&
    !isBareStop(clean.charCodeAt(runEndWs(pos + 6)));
  const isYamlPos = (t: LineTable, pos: number, lineIdx: number): boolean => {
    const first = t.first[lineIdx] ?? 0;
    return (
      pos === first ||
      (pos > first &&
        pos <= (t.yamlPrefixEnd[lineIdx] ?? first) &&
        isHorizWs(clean.charCodeAt(pos - 1)))
    );
  };
  const colOf = (t: LineTable, pos: number): number => {
    const lineIdx = t.id[pos] ?? 0;
    return isYamlPos(t, pos, lineIdx) ? pos - (t.start[lineIdx] ?? 0) : (t.indent[lineIdx] ?? 0);
  };

  const identClassCache = new Map<number, CachedIdentClass>();
  const jwtCache = new Map<number, JwtProbe | null>();
  const quotedKeyCache = new Map<number, KeyMatch | null>();
  const quoteEndCache = new Map<number, number>();
  const hasValueCache = new Int8Array(len).fill(-1);

  const quoteEndAt = (pos: number, quotePos: number, quoteChar: number, openBs: number): number => {
    const cached = quoteEndCache.get(pos);
    if (cached !== undefined) return cached;
    const end =
      quoteChar === 0x22
        ? scanDoubleQuoted(clean, quotePos, openBs, bsMemo)
        : scanSingleQuoted(clean, quotePos, bsMemo);
    quoteEndCache.set(pos, end);
    return end;
  };

  const getIdentClass = (runStart: number, runEnd: number): SuffixClassification => {
    const cached = identClassCache.get(runEnd);
    if (
      cached !== undefined &&
      cached.runStart <= runStart &&
      (cached.cls.kind === KEY_KIND_NONE || cached.cls.matchStart >= runStart)
    )
      return cached.cls;
    const cls = classifyIdentRun(clean, boundaries, runStart, runEnd);
    identClassCache.set(runEnd, { runStart, cls });
    return cls;
  };

  const probeJwtAt = (pos: number): JwtProbe | null => {
    if (
      pos + 25 > len ||
      clean.charCodeAt(pos) !== 0x65 ||
      clean.charCodeAt(pos + 1) !== 0x79 ||
      clean.charCodeAt(pos + 2) !== 0x4a
    )
      return null;
    const seg1End = runEndIdent(pos);
    if (seg1End - pos < 11) return null;
    let cached = jwtCache.get(seg1End);
    if (cached === undefined) {
      cached = null;
      if (seg1End < len && clean.charCodeAt(seg1End) === 0x2e) {
        const seg2End = runEndIdent(seg1End + 1);
        if (seg2End - (seg1End + 1) >= 8 && seg2End < len && clean.charCodeAt(seg2End) === 0x2e) {
          const seg3End = runEndIdent(seg2End + 1);
          if (seg3End - (seg2End + 1) >= 4) cached = { seg2End, seg3End };
        }
      }
      jwtCache.set(seg1End, cached);
    }
    return cached;
  };

  const scanTruncatedJwtAt = (start: number): RedactionSpan | null => {
    if (
      start + 3 >= len ||
      clean.charCodeAt(start) !== 0x65 ||
      clean.charCodeAt(start + 1) !== 0x79 ||
      clean.charCodeAt(start + 2) !== 0x4a
    )
      return null;
    let p = runEndIdent(start);
    if (p === len) return p - start >= 8 ? { start, end: len, text: REDACTED_JWT_MARKER } : null;
    if (clean.charCodeAt(p) !== 0x2e || p - start < 11) return null;
    p = runEndIdent(p + 1);
    if (p === len) return { start, end: len, text: REDACTED_JWT_MARKER };
    if (clean.charCodeAt(p) !== 0x2e) return null;
    return runEndIdent(p + 1) === len ? { start, end: len, text: REDACTED_JWT_MARKER } : null;
  };

  const nextCredential = new Int32Array(len + 1).fill(len);
  if (hasJwtOrBearer) {
    for (let k = 0, from = 0; k < len; k += 1) {
      const ch = clean.charCodeAt(k);
      if (ch !== 0x65 && ch !== 0x42 && ch !== 0x62) continue;
      if (probeJwtAt(k) !== null || (isBearerStart(k) && bearerHasToken(k))) {
        nextCredential.fill(k, from, k + 1);
        from = k + 1;
      }
    }
  }

  const parseQuotedKeyAt = (pos: number, ch: number): KeyMatch | null => {
    let openQuoteChar: number;
    let openBs = 0;
    let identPos: number;
    if (ch === 0x5c) {
      const bsEnd = runEndBs(pos);
      if (bsEnd >= len || clean.charCodeAt(bsEnd) !== 0x22) return null;
      openQuoteChar = 0x22;
      openBs = bsEnd - pos;
      identPos = bsEnd + 1;
    } else {
      openQuoteChar = ch;
      identPos = pos + 1;
    }
    const q = runEndQuotedKey(identPos);
    if (q === identPos) return null;
    let closeEnd = -1;
    if (openQuoteChar === 0x22 && openBs > 0) {
      const bsEnd = runEndBs(q);
      if (bsEnd - q === openBs && bsEnd < len && clean.charCodeAt(bsEnd) === 0x22)
        closeEnd = bsEnd + 1;
    } else if (q < len && clean.charCodeAt(q) === openQuoteChar) {
      closeEnd = q + 1;
    }
    if (closeEnd === -1) return null;
    let keyEnd = q;
    while (keyEnd > identPos && clean.charCodeAt(keyEnd - 1) === 0x20) keyEnd -= 1;
    let keyIdentStart = keyEnd;
    while (keyIdentStart > identPos && isIdentChar(clean.charCodeAt(keyIdentStart - 1)))
      keyIdentStart -= 1;
    if (keyIdentStart === keyEnd) return null;
    const sepStart = runEndWs(closeEnd);
    const sep = matchSeparatorAt(clean, sepStart);
    if (sep === null) return null;
    const cls = getIdentClass(keyIdentStart, keyEnd);
    const hardIdx = cls.kind !== KEY_KIND_NONE ? (prevHard[cls.matchStart] ?? -1) : -1;
    return {
      kind: cls.kind,
      spanStart: hardIdx > keyIdentStart ? hardIdx : pos,
      runStart: keyIdentStart,
      runEnd: keyEnd,
      sepStart,
      sepEnd: sepStart + sep.length,
      sep,
      hasClosingQuote: true,
      isEntryKey:
        hard.id[pos] === hard.id[sepStart] &&
        q <= (nextCredential[identPos] ?? len) &&
        !clean.slice(identPos, q).includes(" "),
    };
  };

  const parseKeyAt = (pos: number, allowAnyKind: boolean): KeyMatch | null => {
    if (pos >= len) return null;
    const ch = clean.charCodeAt(pos);
    if (ch === 0x5c || ch === 0x22 || ch === 0x27) {
      let cached = quotedKeyCache.get(pos);
      if (cached === undefined) {
        cached = parseQuotedKeyAt(pos, ch);
        quotedKeyCache.set(pos, cached);
      }
      return cached !== null && (allowAnyKind || cached.kind !== KEY_KIND_NONE) ? cached : null;
    }
    if (!isIdentChar(ch)) return null;
    const runEnd = runEndIdent(pos);
    let afterKey = runEnd;
    let hasClosingQuote = false;
    if (afterKey < len) {
      const nc = clean.charCodeAt(afterKey);
      if (nc === 0x5c) {
        const bsEnd = runEndBs(afterKey);
        if (bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
          afterKey = bsEnd + 1;
          hasClosingQuote = true;
        }
      } else if (nc === 0x22 || nc === 0x27) {
        afterKey += 1;
        hasClosingQuote = true;
      }
    }
    const sepStart = runEndWs(afterKey);
    const sep = matchSeparatorAt(clean, sepStart);
    if (sep === null) return null;
    const cls = getIdentClass(pos, runEnd);
    if (cls.kind === KEY_KIND_NONE && !allowAnyKind) return null;
    const hardIdx = cls.kind !== KEY_KIND_NONE ? (prevHard[cls.matchStart] ?? -1) : -1;
    return {
      kind: cls.kind,
      spanStart: hardIdx > pos ? hardIdx : pos,
      runStart: pos,
      runEnd,
      sepStart,
      sepEnd: sepStart + sep.length,
      sep,
      hasClosingQuote,
      isEntryKey:
        !hasClosingQuote &&
        hard.id[pos] === hard.id[sepStart] &&
        runEnd <= (nextCredential[pos] ?? len),
    };
  };

  const skipTags = (t: LineTable, from: number, lineEnd: number): TagChainInfo => {
    let p = from;
    let lastTag = -1;
    let lastStart = -1;
    let seen: number[] | undefined;
    while (p < lineEnd) {
      const hit = t.tags.get(p);
      if (hit !== undefined) {
        p = hit.pos;
        lastTag = hit.lastTag;
        lastStart = hit.lastStart;
        break;
      }
      const ch = clean.charCodeAt(p);
      if (ch !== 0x21 && ch !== 0x26) break;
      const e = Math.min(
        getRunEnd(clean, p + 1, tagMemo, (c) => !isBareStop(c)),
        lineEnd,
      );
      if (e === p + 1 || (e < lineEnd && !isHorizWs(clean.charCodeAt(e)))) break;
      (seen ??= []).push(p);
      lastStart = p;
      lastTag = e;
      p = Math.min(runEndHorizWs(e), lineEnd);
    }
    const res: TagChainInfo = { pos: p, lastTag, lastStart };
    if (seen !== undefined) {
      for (const s of seen) t.tags.set(s, res);
    }
    return res;
  };

  const yamlSuffix = (t: LineTable, key: KeyMatch): YamlSuffixInfo => {
    const afterSep = key.sepEnd;
    const lineEnd = t.end[t.id[key.sepStart] ?? 0] ?? len;
    if (afterSep >= lineEnd) return { kind: "empty", pos: lineEnd, lastTag: -1, commentStart: -1 };
    const cached = t.suffix.get(afterSep);
    if (cached !== undefined) return cached;
    const p0 = isHorizWs(clean.charCodeAt(afterSep))
      ? Math.min(runEndHorizWs(afterSep), lineEnd)
      : afterSep;
    const { pos: p, lastTag } = skipTags(t, p0, lineEnd);
    let info: YamlSuffixInfo;
    if (p >= lineEnd) {
      info = { kind: "empty", pos: p, lastTag, commentStart: -1 };
    } else if (
      clean.charCodeAt(p) === 0x23 &&
      (p === afterSep || isHorizWs(clean.charCodeAt(p - 1)))
    ) {
      info = { kind: "empty", pos: p, lastTag, commentStart: p };
    } else if (clean.charCodeAt(p) === 0x7c || clean.charCodeAt(p) === 0x3e) {
      const q = Math.min(
        getRunEnd(clean, p + 1, indicatorMemo, (c) => c === 0x2b || c === 0x2d || isAsciiDigit(c)),
        lineEnd,
      );
      const afterInd = Math.min(runEndHorizWs(q), lineEnd);
      const isInd = afterInd >= lineEnd || (clean.charCodeAt(afterInd) === 0x23 && afterInd > q);
      info = isInd
        ? { kind: "indicator", pos: p, lastTag, commentStart: afterInd < lineEnd ? afterInd : -1 }
        : { kind: "plain", pos: p, lastTag, commentStart: -1 };
    } else {
      info = { kind: "plain", pos: p, lastTag, commentStart: -1 };
    }
    t.suffix.set(afterSep, info);
    return info;
  };

  interface BlockSpec {
    readonly t: LineTable;
    readonly first: number;
    readonly col: number;
    readonly kind: "empty" | "indicator" | "plain" | "header";
  }
  const firstChildLine = (
    t: LineTable,
    from: number,
    col: number,
    kind: BlockSpec["kind"],
  ): number => {
    let c = t.nextContent[from] ?? -1;
    const nb = t.nextNonBlank[from] ?? -1;
    if (kind === "indicator" && nb !== -1 && (t.indent[nb] ?? 0) > col) c = nb;
    if (c === -1) return -1;
    const ind = t.indent[c] ?? 0;
    return ind > col || (kind !== "plain" && ind === col && t.dash[c] === 1) ? c : -1;
  };
  const blockEnd = (b: BlockSpec): number =>
    (b.kind === "plain" ? b.t.endPlain : b.t.endSeq)[(b.t.start[b.first] ?? 0) + b.col] ?? len;
  const keyBlock = (key: KeyMatch, t: LineTable): BlockSpec | null => {
    if (key.sep !== ":") return null;
    const kind = yamlSuffix(t, key).kind;
    if (
      kind === "plain" &&
      (key.kind === KEY_KIND_STRUCTURAL || !isYamlPos(t, key.spanStart, t.id[key.spanStart] ?? 0))
    )
      return null;
    const col = colOf(t, key.spanStart);
    const first = firstChildLine(t, t.id[key.sepStart] ?? 0, col, kind);
    return first === -1 ? null : { t, first, col, kind };
  };
  const hardBlock = (key: KeyMatch): BlockSpec | null =>
    hard === lf || key.kind === KEY_KIND_HEADER ? null : keyBlock(key, hard);

  const valueStart = (
    key: KeyMatch,
    block: BlockSpec | null,
  ): { readonly pos: number; readonly next: number; readonly crossed: boolean } => {
    const line = lf.id[key.sepStart] ?? 0;
    let p = key.sepEnd;
    if (key.sep === ":") {
      const info = yamlSuffix(lf, key);
      if (info.commentStart !== -1 && block === null)
        return { pos: info.commentStart, next: -1, crossed: false };
      p = info.commentStart === -1 || info.kind === "indicator" ? info.pos : (lf.end[line] ?? len);
    }
    p = runEndWs(p);
    if (p >= len || (lf.id[p] ?? 0) === line) return { pos: p, next: -1, crossed: false };
    const next = lf.nextContent[line] ?? -1;
    return { pos: next === -1 ? p : runEndWs(lf.first[next] ?? p), next, crossed: true };
  };

  let eqContext: { readonly quoteClose: Int32Array; readonly containerClose: Uint8Array } | null =
    null;
  const getEqContext = (): {
    readonly quoteClose: Int32Array;
    readonly containerClose: Uint8Array;
  } => {
    if (eqContext !== null) return eqContext;
    const quoteClose = new Int32Array(len).fill(-1);
    const containerClose = new Uint8Array(len);
    const stack: number[] = [];
    let prevNonWs = 0;
    let p = 0;
    const markClose = (from: number, closeStart: number): void => {
      for (let k = from; k < closeStart; k += 1) quoteClose[k] = closeStart;
    };
    while (p < len) {
      const ch = clean.charCodeAt(p);
      const top = stack[stack.length - 1] ?? 0;
      if (isSpace(ch)) {
        containerClose[p] = top;
        p += 1;
        continue;
      }
      if (ch === 0x5c) {
        const bsEnd = runEndBs(p);
        const openBs = bsEnd - p;
        if (bsEnd >= len || clean.charCodeAt(bsEnd) !== 0x22) {
          containerClose.fill(top, p, bsEnd);
          prevNonWs = 0x5c;
          p = bsEnd;
          continue;
        }
        const qEnd = scanDoubleQuoted(clean, bsEnd, openBs, bsMemo);
        let closeStart = qEnd > bsEnd + 1 && qEnd < len ? qEnd - openBs - 1 : len;
        if (qEnd === len && qEnd > bsEnd + 1 && clean.charCodeAt(len - 1) === 0x22) {
          let bs = 0;
          while (len - 2 - bs >= bsEnd + 1 && clean.charCodeAt(len - 2 - bs) === 0x5c) bs += 1;
          if (bs === openBs) closeStart = len - 1 - openBs;
        }
        markClose(bsEnd + 1, closeStart);
        prevNonWs = 0x22;
        p = qEnd;
        continue;
      }
      if (ch === 0x22) {
        const qEnd = scanDoubleQuoted(clean, p, 0, bsMemo);
        let closeStart = qEnd > p + 1 && qEnd < len ? qEnd - 1 : len;
        if (qEnd === len && qEnd > p + 1 && clean.charCodeAt(len - 1) === 0x22) {
          let bs = 0;
          while (len - 2 - bs > p && clean.charCodeAt(len - 2 - bs) === 0x5c) bs += 1;
          if ((bs & 1) === 0) closeStart = len - 1;
        }
        markClose(p + 1, closeStart);
        prevNonWs = 0x22;
        p = qEnd;
        continue;
      }
      if (
        ch === 0x27 &&
        (prevNonWs === 0 || isPrevContainerChar(prevNonWs) || isSpace(clean.charCodeAt(p - 1)))
      ) {
        const qEnd = scanSingleQuoted(clean, p, bsMemo);
        const closed = qEnd > p + 1 && (qEnd < len || clean.charCodeAt(len - 1) === 0x27);
        markClose(p + 1, closed ? qEnd - 1 : len);
        prevNonWs = 0x27;
        p = qEnd;
        continue;
      }
      if (ch === 0x7b || ch === 0x5b) {
        containerClose[p] = top;
        if (stack.length < MAX_CONTAINER_DEPTH) stack.push(ch === 0x7b ? 0x7d : 0x5d);
      } else if (ch === 0x7d || ch === 0x5d) {
        if (top === ch) stack.pop();
        containerClose[p] = stack[stack.length - 1] ?? 0;
      } else {
        containerClose[p] = top;
      }
      prevNonWs = ch;
      p += 1;
    }
    eqContext = { quoteClose, containerClose };
    return eqContext;
  };

  const hasQuoteAt = (pos: number): boolean => {
    const ch = clean.charCodeAt(pos);
    return (
      ch === 0x22 ||
      ch === 0x27 ||
      (ch === 0x5c && runEndBs(pos) < len && clean.charCodeAt(runEndBs(pos)) === 0x22)
    );
  };
  const isKeyOrQuoteAt = (pos: number): boolean => {
    if (pos >= len) return false;
    if (hasQuoteAt(pos)) return true;
    const km = parseKeyAt(pos, true);
    return km !== null && (km.sep === "=" || km.sep === ":");
  };
  const isBareContRedacted = (pos: number): boolean => {
    const after = pos + REDACTED_VALUE.length;
    return (
      pos < len &&
      clean.charCodeAt(pos) === 0x5b &&
      clean.startsWith(REDACTED_VALUE, pos) &&
      after < len &&
      isBareContChar(clean.charCodeAt(after)) &&
      !(isBearerStart(after) && bearerHasToken(after)) &&
      !(isTokenStart(after) && parseKeyAt(after, false) !== null)
    );
  };
  const markerEndAt = (pos: number): number => {
    const end = isRedactionMarkerAt(clean, pos);
    return end !== -1 && end - pos === REDACTED_VALUE.length && isBareContRedacted(pos) ? -1 : end;
  };
  const isEqContainerMarkerItemAt = (pos: number, cClose: number): boolean => {
    const start = runEndHorizWs(pos);
    const mEnd = markerEndAt(start);
    if (mEnd === -1) return false;
    return (
      mEnd >= len ||
      isSpace(clean.charCodeAt(mEnd)) ||
      clean.charCodeAt(mEnd) === 0x2c ||
      clean.charCodeAt(mEnd) === 0x3b ||
      clean.charCodeAt(mEnd) === cClose
    );
  };
  const shouldStopEqContainer = (p: number, ch: number, cClose: number): boolean => {
    if (
      (ch === 0x2c || ch === 0x3b) &&
      (isKeyOrQuoteAt(p + 1) || isEqContainerMarkerItemAt(p + 1, cClose))
    )
      return true;
    if (ch !== cClose) return false;
    const next = p + 1;
    return next >= len || isSpace(clean.charCodeAt(next)) || isEqRunDelim(clean.charCodeAt(next));
  };
  const isEqQuoteTerminatedAt = (qClose: number): boolean => {
    const next = runEndBs(qClose) + 1;
    return next >= len || isBareStop(clean.charCodeAt(next));
  };
  const isEqBoolStopAt = (key: KeyMatch, p: number, after: number, nc: number): boolean => {
    if (isSpace(nc)) return true;
    const ctx = getEqContext();
    const qClose = ctx.quoteClose[p] ?? -1;
    if (!isEqRunDelim(nc))
      return (
        (nc === 0x22 || nc === 0x27 || nc === 0x5c) &&
        qClose === after &&
        isEqQuoteTerminatedAt(qClose)
      );
    if (qClose !== -1) {
      const q = Math.min(qClose, runEndEqDelim(after));
      return q >= qClose ? isEqQuoteTerminatedAt(qClose) : isSpace(clean.charCodeAt(q));
    }
    const cClose = ctx.containerClose[key.spanStart] ?? 0;
    if (cClose !== 0 && shouldStopEqContainer(after, nc, cClose)) return true;
    const q = runEndEqDelim(after);
    return q >= len || isSpace(clean.charCodeAt(q));
  };

  const matchEligibleBareBooleanAt = (key: KeyMatch, pos: number): number => {
    if (!hasBooleanPredicatePrefix(clean, key.runStart, key.runEnd)) return 0;
    if (
      key.kind === KEY_KIND_HEADER &&
      !hasNonHyphenHeaderBoundary(clean, boundaries, key.runStart, key.runEnd)
    )
      return 0;
    const keyLine = lf.id[key.sepStart] ?? 0;
    const valLine = lf.id[pos] ?? 0;
    if (valLine !== keyLine && lf.nextNonBlank[keyLine] !== valLine) return 0;
    const litLen = matchBareBoolLen(clean, pos);
    if (litLen === 0) return 0;
    const after = pos + litLen;
    if (after >= len) return litLen;
    const nc = clean.charCodeAt(after);
    if (key.sep !== ":") return isEqBoolStopAt(key, pos, after, nc) ? litLen : 0;
    if (key.kind === KEY_KIND_HEADER) return !isIdentChar(nc) ? litLen : 0;
    if (isBareStop(nc)) return litLen;
    if (nc === 0x2e && (after + 1 >= len || isSpace(clean.charCodeAt(after + 1)))) return litLen;
    if (nc === 0x27 || nc === 0x22) {
      const qClose = getEqContext().quoteClose[pos] ?? -1;
      if (qClose === after && isEqQuoteTerminatedAt(qClose)) return litLen;
    }
    if (nc === 0x5c && after + 1 < len) {
      const esc = clean.charCodeAt(after + 1);
      const afterEsc = after + 2 < len ? clean.charCodeAt(after + 2) : -1;
      if (
        (esc === 0x6e || esc === 0x72 || esc === 0x74) &&
        (afterEsc === -1 || afterEsc === 0x7d || afterEsc === 0x5d || afterEsc === 0x2c)
      ) {
        return litLen;
      }
    }
    return 0;
  };

  const rule4 = (lineIdx: number, outer: KeyMatch): boolean | KeyMatch => {
    if (outer.kind === KEY_KIND_HEADER && outer.sep === "=" && lf.hasHeaderDelim[lineIdx] === 1)
      return false;
    const km = parseKeyAt(lf.first[lineIdx] ?? 0, true);
    if (km === null || km.sep !== outer.sep || !km.isEntryKey) return false;
    if (outer.sep === ":" && km.sepEnd < len && !isSpace(clean.charCodeAt(km.sepEnd))) return false;
    if (
      outer.sep === "=" &&
      (km.sepEnd >= len ||
        clean.charCodeAt(km.sepEnd) === 0x3d ||
        isSpace(clean.charCodeAt(km.sepEnd)))
    )
      return false;
    if (km.kind === KEY_KIND_SCALAR || km.kind === KEY_KIND_HEADER) return false;
    return km.kind === KEY_KIND_STRUCTURAL ? km : true;
  };

  const checkEqSepHasValue = (key: KeyMatch, p: number, ch: number): boolean => {
    if (!isEqRunDelim(ch)) return true;
    const ctx = getEqContext();
    const rawQClose = ctx.quoteClose[p] ?? -1;
    const qClose = rawQClose !== -1 ? rawQClose : inJsonQuotes ? len : -1;
    if (qClose !== -1) {
      const q = Math.min(qClose, runEndEqDelim(p));
      return q < qClose && !isSpace(clean.charCodeAt(q));
    }
    const scanClose = ctx.containerClose[p] ?? 0;
    if (scanClose !== 0 && shouldStopEqContainer(p, ch, scanClose)) return false;
    const next = p + 1;
    const isEndOrWs = next >= len || isSpace(clean.charCodeAt(next));
    if (ch === 0x5d || ch === 0x7d) {
      const cClose = ctx.containerClose[key.spanStart] ?? 0;
      if (cClose !== 0 && ch === cClose && (isEndOrWs || isEqRunDelim(clean.charCodeAt(next))))
        return false;
      if (cClose === 0 && isEndOrWs) return false;
    } else {
      if (isEndOrWs) return false;
      const afterDelim = parseKeyAt(next, true);
      if (
        afterDelim !== null &&
        afterDelim.kind === KEY_KIND_NONE &&
        (afterDelim.sep === "=" || afterDelim.sep === ":")
      )
        return false;
    }
    const q = runEndEqDelim(p);
    return q < len && !isSpace(clean.charCodeAt(q));
  };

  const startsCredentialAt = (pos: number): boolean => {
    if (pos >= len) return false;
    if (isTokenStart(pos)) {
      const km = parseKeyAt(pos, false);
      if (km !== null && km.spanStart <= pos && hasValue(km)) return true;
    }
    return isBearerStart(pos) && bearerHasToken(pos) && markerEndAt(runEndWs(pos + 6)) === -1;
  };

  const stepHasValue = (key: KeyMatch): boolean | KeyMatch => {
    const block = keyBlock(key, lf);
    if (block !== null || hardBlock(key) !== null) {
      if (
        block !== null &&
        block.kind === "empty" &&
        hasBooleanPredicatePrefix(clean, key.runStart, key.runEnd)
      ) {
        const firstLine = lf.nextNonBlank[lf.id[key.sepStart] ?? 0] ?? -1;
        const valPos = firstLine !== -1 ? (lf.first[firstLine] ?? len) : len;
        const litLen =
          firstLine !== -1 && lf.nextContent[firstLine] === -1
            ? matchEligibleBareBooleanAt(key, valPos)
            : 0;
        if (litLen > 0 && runEndHorizWs(valPos + litLen) >= (lf.end[firstLine] ?? len))
          return false;
      }
      return true;
    }
    const structural = key.kind === KEY_KIND_STRUCTURAL;
    if (!structural && key.sep === ":" && yamlSuffix(lf, key).lastTag !== -1) return true;
    const { pos: p, next } = valueStart(key, block);
    if (p >= len) return false;
    if (next !== -1) {
      const sib = rule4(next, key);
      if (sib === true) return false;
      if (sib !== false && !structural) return sib;
    }
    const ch = clean.charCodeAt(p);
    if (!structural) {
      if (matchEligibleBareBooleanAt(key, p) > 0) return false;
      if (
        (key.sep === "=" || key.sep === "==") &&
        (key.kind !== KEY_KIND_HEADER || ch === 0x7d || ch === 0x5d)
      )
        return checkEqSepHasValue(key, p, ch);
      return !(
        ch === 0x7d ||
        ch === 0x5d ||
        (key.kind !== KEY_KIND_HEADER && (ch === 0x2c || ch === 0x3b))
      );
    }
    if (isRedactionMarkerAt(clean, p) !== -1) return false;
    if (ch === 0x7b || ch === 0x5b || hasQuoteAt(p) || probeJwtAt(p) !== null) return true;
    if (isBearerStart(p) && bearerHasToken(p) && markerEndAt(runEndWs(p + 6)) === -1) return true;
    return parseKeyAt(p, false) ?? false;
  };

  const hasValue = (key: KeyMatch): boolean => {
    const first = hasValueCache[key.spanStart] ?? -1;
    if (first !== -1) return first === 1;
    let step = stepHasValue(key);
    if (typeof step === "boolean") {
      hasValueCache[key.spanStart] = step ? 1 : 0;
      return step;
    }
    const visited: number[] = [key.spanStart];
    while (typeof step !== "boolean") {
      const cached = hasValueCache[step.spanStart] ?? -1;
      if (cached !== -1) {
        step = cached === 1;
        break;
      }
      visited.push(step.spanStart);
      step = stepHasValue(step);
    }
    for (const pos of visited) hasValueCache[pos] = step ? 1 : 0;
    return step;
  };

  // End of the JSON container opening at `pos`, so a bare value never stops between a pair name and its secret.
  const jsonContainerEnd = (pos: number): number => {
    const ch = clean.charCodeAt(pos);
    if (ch !== 0x7b && ch !== 0x5b) return -1;
    JSON_ITEM_START_RE.lastIndex = skipLooseWs(clean, pos + 1);
    return JSON_ITEM_START_RE.test(clean) ? scanContainer(clean, pos, bsMemo).end : -1;
  };

  const scanBareValue = (start: number): number => {
    let p = start;
    if (isBareContRedacted(p)) p += REDACTED_VALUE.length;
    while (
      p < len &&
      !isBareStop(clean.charCodeAt(p)) &&
      (p === start || !startsCredentialAt(clean.charCodeAt(p) === 0x80 ? p + 1 : p))
    ) {
      const jEnd = jsonContainerEnd(p);
      p = jEnd !== -1 ? jEnd : p + 1;
    }
    return p;
  };

  const bearerTokenEnd = (pos: number): number => {
    let open = skipLooseWs(clean, pos);
    const q = clean.charCodeAt(open);
    if (q === 0x22 || q === 0x27 || q === 0x60) open = skipLooseWs(clean, open + 1);
    return scanBareValue(jsonContainerEnd(open) !== -1 ? open : pos);
  };

  const isAdjoinedStop = (p: number, limit: number): boolean => {
    const ch = clean.charCodeAt(p);
    if (isBareStop(ch) || ch === 0x3e || ch === 0x29) return true;
    if (ch === 0x2f && p + 1 < limit && clean.charCodeAt(p + 1) === 0x3e) return true;
    if (ch === 0x26 && p + 1 < limit && clean.charCodeAt(p + 1) === 0x26) return true;
    if ((ch === 0x3a || ch === 0x2e) && (p + 1 >= limit || isSpace(clean.charCodeAt(p + 1))))
      return true;
    return false;
  };

  const isAdjoinedEndAfterQuote = (p: number, openBs: number, limit: number): boolean => {
    if (p >= limit || isAdjoinedStop(p, limit)) return true;
    const ch = clean.charCodeAt(p);
    return (
      openBs > 0 &&
      ch === 0x5c &&
      p + 1 < limit &&
      (clean.charCodeAt(p + 1) === 0x6e ||
        clean.charCodeAt(p + 1) === 0x72 ||
        clean.charCodeAt(p + 1) === 0x74)
    );
  };

  const adjoinedValueEnd = (qEnd: number, openBs: number): number => {
    if (qEnd >= len) return qEnd;
    const lineEnd = lf.end[lf.id[qEnd] ?? 0] ?? len;
    if (qEnd >= lineEnd || isAdjoinedStop(qEnd, lineEnd) || startsCredentialAt(qEnd)) return qEnd;
    const first = clean.charCodeAt(qEnd);
    if (first === 0x22 && (openBs > 0 || isAdjoinedEndAfterQuote(qEnd + 1, openBs, lineEnd)))
      return qEnd;
    if (first === 0x27 && isAdjoinedEndAfterQuote(qEnd + 1, openBs, lineEnd)) return qEnd;
    if (first === 0x5c) {
      const bsEnd = Math.min(lineEnd, runEndBs(qEnd));
      const bsLen = bsEnd - qEnd;
      if (
        openBs === 0 ||
        bsLen !== openBs ||
        bsEnd >= lineEnd ||
        clean.charCodeAt(bsEnd) !== 0x22 ||
        isAdjoinedEndAfterQuote(bsEnd + 1, openBs, lineEnd)
      ) {
        return qEnd;
      }
    }
    let p = qEnd;
    while (p < lineEnd) {
      const ch = clean.charCodeAt(p);
      if (isAdjoinedStop(p, lineEnd) || startsCredentialAt(p)) break;
      if (ch === 0x5c) {
        const bsEnd = Math.min(lineEnd, runEndBs(p));
        const bsLen = bsEnd - p;
        const nc = bsEnd < lineEnd ? clean.charCodeAt(bsEnd) : -1;
        if (nc === 0x22 && openBs > 0 && bsLen < openBs) break;
        if (nc === 0x22 && openBs > 0 && bsLen === openBs) {
          if (isAdjoinedEndAfterQuote(bsEnd + 1, openBs, lineEnd)) break;
          p = scanDoubleQuoted(clean, bsEnd, openBs, bsMemo, lineEnd);
          continue;
        }
        p = (nc === 0x22 || nc === 0x27) && (bsLen & 1) === 1 ? bsEnd + 1 : bsEnd;
        continue;
      }
      if (ch === 0x22 && openBs === 0) {
        if (isAdjoinedEndAfterQuote(p + 1, 0, lineEnd)) break;
        p = scanDoubleQuoted(clean, p, 0, bsMemo, lineEnd);
        continue;
      }
      if (ch === 0x27) {
        if (isAdjoinedEndAfterQuote(p + 1, openBs, lineEnd)) break;
        p = scanSingleQuoted(clean, p, bsMemo, lineEnd);
        continue;
      }
      const jEnd = jsonContainerEnd(p);
      if (jEnd !== -1) return jEnd;
      p += 1;
    }
    return Math.min(p, lineEnd);
  };

  const scanEqBareValue = (start: number): number => {
    const { quoteClose, containerClose } = getEqContext();
    const rawQClose = quoteClose[start] ?? -1;
    const qClose = rawQClose !== -1 ? rawQClose : inJsonQuotes ? len : -1;
    const cClose = qClose === -1 ? (containerClose[start] ?? 0) : 0;
    let p = start;
    if (isBareContRedacted(p)) p += REDACTED_VALUE.length;
    while (p < len) {
      const ch = clean.charCodeAt(p);
      if (isSpace(ch)) break;
      if (qClose !== -1 && p >= qClose) {
        const next = runEndBs(p) + 1;
        return next >= len || isBareStop(clean.charCodeAt(next)) ? p : scanBareValue(p);
      }
      if (cClose !== 0 && shouldStopEqContainer(p, ch, cClose)) break;
      if (p > start && startsCredentialAt(p)) break;
      const jEnd = jsonContainerEnd(p);
      p = jEnd !== -1 ? jEnd : p + 1;
      if (qClose !== -1 && qClose < p) return startsCredentialAt(p) ? p : scanBareValue(p);
    }
    if (p >= len || isSpace(clean.charCodeAt(p)) || (qClose !== -1 && p >= qClose)) {
      while (p > start && isEqRunDelim(clean.charCodeAt(p - 1))) p -= 1;
    }
    return p;
  };

  interface ValueResult {
    readonly end: number;
    readonly closed: boolean;
    readonly header: KeyMatch | null;
    readonly walk: number;
    readonly isQuotedOrContainer: boolean;
  }
  const extendHard = (key: KeyMatch, end: number): number => {
    const hb = hardBlock(key);
    return hb !== null ? Math.max(end, blockEnd(hb)) : end;
  };
  const shouldDeclineQuoted = (qStart: number, crossed: boolean, outerSep: string): boolean => {
    const inner = parseKeyAt(qStart, true);
    return (
      inner !== null &&
      ((inner.kind !== KEY_KIND_NONE && hasValue(inner)) ||
        (crossed && inner.isEntryKey && inner.sep === outerSep))
    );
  };

  const scanQuotedRule = (
    key: KeyMatch,
    p: number,
    ch: number,
    block: BlockSpec | null,
    crossed: boolean,
    header: KeyMatch | null,
  ): ValueResult | null => {
    let quotePos = ch === 0x5c ? -1 : p;
    let quoteChar = ch;
    let openBs = 0;
    if (ch === 0x5c) {
      const bsEnd = runEndBs(p);
      if (bsEnd >= len || clean.charCodeAt(bsEnd) !== 0x22) return null;
      quotePos = bsEnd;
      quoteChar = 0x22;
      openBs = bsEnd - p;
    }
    const qEnd = quoteEndAt(p, quotePos, quoteChar, openBs);
    const findBlockKeyWalk = (): ValueResult | null => {
      for (const b of [block, hardBlock(key)]) {
        if (b === null) continue;
        const pl = b.t.id[p] ?? 0;
        if (
          pl <= (b.t.id[key.sepStart] ?? 0) ||
          !isYamlPos(b.t, p, pl) ||
          (b.t.indent[pl] ?? 0) <= b.col
        )
          continue;
        const end = blockEnd(b);
        if (end < qEnd) continue;
        let walk = p;
        if (parseKeyAt(p, true) === null) {
          walk = hard.start[hard.id[qEnd - 1] ?? 0] ?? 0;
          while (walk > p && isIdentChar(clean.charCodeAt(walk - 1))) walk -= 1;
        }
        return { end, closed: true, header, walk, isQuotedOrContainer: false };
      }
      return null;
    };
    if (key.sep === ":" && clean.charCodeAt(runEndHorizWs(qEnd)) === 0x3a) {
      const bRes = findBlockKeyWalk();
      if (bRes !== null) return bRes;
    }
    if (shouldDeclineQuoted(p, crossed, key.sep)) return null;
    const completed =
      qEnd < len || (qEnd === len && len > quotePos + 1 && clean.charCodeAt(len - 1) === quoteChar);
    const finalEnd = completed ? adjoinedValueEnd(qEnd, openBs) : qEnd;
    return {
      end: finalEnd,
      closed: true,
      header,
      walk: finalEnd,
      isQuotedOrContainer: completed && finalEnd === qEnd,
    };
  };

  const scanValue = (initialKey: KeyMatch): ValueResult | null => {
    let key: KeyMatch = initialKey;
    let header: KeyMatch | null = null;
    const finish = (
      end: number,
      closed: boolean,
      walk: number,
      isQuotedOrContainer: boolean,
    ): ValueResult => ({
      end: closed ? end : extendHard(key, end),
      closed,
      header,
      walk,
      isQuotedOrContainer,
    });
    const fallback = (info: YamlSuffixInfo | null): ValueResult | null => {
      if (key.kind !== KEY_KIND_STRUCTURAL && info !== null && info.lastTag !== -1)
        return finish(info.lastTag, false, info.lastTag, false);
      const hb = hardBlock(key);
      return hb !== null
        ? { end: blockEnd(hb), closed: true, header, walk: key.sepEnd, isQuotedOrContainer: false }
        : null;
    };
    while (true) {
      const info = key.sep === ":" ? yamlSuffix(lf, key) : null;
      const block = keyBlock(key, lf);
      if (info !== null && info.kind === "indicator" && block === null) {
        const indEnd = scanBareValue(info.pos);
        return finish(indEnd, false, indEnd, false);
      }
      if (
        info !== null &&
        info.kind === "empty" &&
        info.lastTag !== -1 &&
        info.commentStart === -1 &&
        block === null
      ) {
        return finish(info.lastTag, false, info.lastTag, false);
      }
      const vs = valueStart(key, block);
      let p = vs.pos;
      if (p >= len) return fallback(info);
      let ch = clean.charCodeAt(p);
      if (key.sep === ":" && vs.crossed && (ch === 0x21 || ch === 0x26)) {
        const lineEnd = lf.end[lf.id[p] ?? 0] ?? len;
        const chain = skipTags(lf, p, lineEnd);
        if (chain.lastTag !== -1) {
          p =
            chain.pos >= lineEnd || isBareStop(clean.charCodeAt(chain.pos))
              ? chain.lastStart
              : chain.pos;
          ch = clean.charCodeAt(p);
        }
      }
      if (ch === 0x22 || ch === 0x27 || ch === 0x5c) {
        const qRes = scanQuotedRule(key, p, ch, block, vs.crossed, header);
        if (qRes !== null) return qRes;
      }
      if (ch === 0x7b || ch === 0x5b) {
        const cRes = scanContainer(clean, p, bsMemo);
        if (
          cRes.completed &&
          cRes.end < len &&
          !isBareStop(clean.charCodeAt(cRes.end)) &&
          !startsCredentialAt(cRes.end)
        ) {
          const bareEnd = scanBareValue(cRes.end);
          return finish(bareEnd, false, bareEnd, false);
        }
        return finish(cRes.end, cRes.completed, cRes.end, cRes.completed);
      }
      if (block !== null)
        return {
          end: blockEnd(block),
          closed: true,
          header,
          walk: key.sepEnd,
          isQuotedOrContainer: false,
        };
      if (vs.next !== -1 && rule4(vs.next, key) === true) return fallback(info);
      const nextKey = parseKeyAt(p, false);
      if (nextKey !== null && hasValue(nextKey)) {
        if (nextKey.kind === KEY_KIND_HEADER) header = nextKey;
        key = nextKey;
        continue;
      }
      if (isBearerStart(p) && hasBearerSep(p)) {
        let bPos = p;
        let prevCur = -1;
        let lastByBoundary = false;
        let chainedCred: KeyMatch | null = null;
        while (runEndWs(bPos + 6) < len) {
          const afterBearer = runEndWs(bPos + 6);
          if (hasBearerSep(afterBearer)) {
            prevCur = bPos;
            lastByBoundary = afterBearer + 6 < len && !isSpace(clean.charCodeAt(afterBearer + 6));
            bPos = afterBearer;
            continue;
          }
          const innerCred = parseKeyAt(afterBearer, false);
          if (innerCred !== null && hasValue(innerCred)) {
            chainedCred = innerCred;
            break;
          }
          const mEnd = markerEndAt(afterBearer);
          if (mEnd !== -1) return finish(mEnd, false, mEnd, false);
          if (!isBareStop(clean.charCodeAt(afterBearer))) {
            const bEnd = bearerTokenEnd(afterBearer);
            return finish(bEnd, false, bEnd, false);
          }
          break;
        }
        if (chainedCred !== null) {
          if (chainedCred.kind === KEY_KIND_HEADER) header = chainedCred;
          key = chainedCred;
          continue;
        }
        if (prevCur !== -1 && lastByBoundary)
          return finish(scanBareValue(bPos), false, scanBareValue(bPos), false);
      }
      if (
        key.kind === KEY_KIND_HEADER &&
        (ch === 0x2c || ch === 0x3b || ch === 0x7d || ch === 0x5d)
      )
        return finish(p + 1, false, p + 1, false);
      if (key.kind !== KEY_KIND_HEADER && (key.sep === "=" || key.sep === "==")) {
        if (isSpace(ch)) return fallback(info);
        const eqEnd = scanEqBareValue(p);
        return eqEnd > p ? finish(eqEnd, false, eqEnd, false) : fallback(info);
      }
      if (isBareStop(ch)) return fallback(info);
      const bareEnd = scanBareValue(p);
      return bareEnd > p ? finish(bareEnd, false, bareEnd, false) : fallback(info);
    }
  };

  const isHeaderField = (key: KeyMatch, valRes: ValueResult): boolean => {
    if (!valRes.isQuotedOrContainer || !valRes.closed) return false;
    const afterVal = runEndHorizWs(valRes.end);
    const ac = afterVal < len ? clean.charCodeAt(afterVal) : -1;
    if (ac !== -1 && ac !== 0x2c && ac !== 0x7d && ac !== 0x5d && ac !== 0x0a) return false;
    if (key.hasClosingQuote) return true;
    const lineStart = lf.start[lf.id[key.spanStart] ?? 0] ?? 0;
    let prev = key.spanStart - 1;
    while (prev >= lineStart && isHorizWs(clean.charCodeAt(prev))) prev -= 1;
    return (
      prev >= lineStart &&
      (clean.charCodeAt(prev) === 0x7b ||
        clean.charCodeAt(prev) === 0x2c ||
        clean.charCodeAt(prev) === 0x5b)
    );
  };
  const headerLineOf = (key: KeyMatch, res: ValueResult): KeyMatch | null => {
    const h = res.header ?? (key.kind === KEY_KIND_HEADER ? key : null);
    return h === null || isHeaderField(h, res) ? null : h;
  };
  const redactionEnd = (key: KeyMatch): number => {
    const res = hasValue(key) ? scanValue(key) : null;
    if (res === null) return -1;
    let end = res.end;
    let q = res.walk;
    let header = headerLineOf(key, res);
    if (header !== null) {
      end = realLineEnd[Math.max(0, end - 1)] ?? len;
      // Extend header line across a multi-line `{`/`[` container started on the same line (e.g. `Cookie: x {"name":...,\n"value":"SECRET"}`).
      for (let cp = header.sepEnd; cp < end; cp += 1) {
        const cc = clean.charCodeAt(cp);
        if (cc !== 0x7b && cc !== 0x5b) continue;
        const cRes = scanContainer(clean, cp, bsMemo);
        if (!cRes.completed) {
          end = len;
          break;
        }
        if (cRes.end > end) end = realLineEnd[Math.max(0, cRes.end - 1)] ?? len;
        break;
      }
    }
    while (true) {
      while (q < end) {
        const inner = isTokenStart(q) ? parseKeyAt(q, false) : null;
        const r = inner !== null && hasValue(inner) ? scanValue(inner) : null;
        if (inner === null || r === null) {
          q += 1;
          continue;
        }
        const h = headerLineOf(inner, r);
        const e =
          header !== null || h !== null ? (realLineEnd[Math.max(0, r.end - 1)] ?? len) : r.end;
        if (e > end) {
          end = e;
          header ??= h;
        }
        q = Math.max(q + 1, r.walk);
      }
      if (header === null) return end;
      const col = colOf(lf, header.spanStart);
      const first = firstChildLine(lf, lf.id[end] ?? 0, col, "header");
      if (first === -1) return end;
      end = blockEnd({ t: lf, first, col, kind: "header" });
      q = lf.start[first] ?? end;
    }
  };

  const scanStandaloneBearer = (
    start: number,
  ): { readonly span: RedactionSpan | null; readonly next: number } => {
    const afterBs =
      clean.charCodeAt(clean.charCodeAt(start - 1) === 0x80 ? start - 2 : start - 1) === 0x5c;
    let cur = start;
    let tokStart = runEndWs(start + 6);
    let prevCur = -1;
    let lastByBoundary = false;
    while (tokStart < len && hasBearerSep(tokStart)) {
      prevCur = cur;
      lastByBoundary = tokStart + 6 < len && !isSpace(clean.charCodeAt(tokStart + 6));
      cur = tokStart;
      tokStart = runEndWs(tokStart + 6);
    }
    if (tokStart < len && !isBareStop(clean.charCodeAt(tokStart))) {
      const mEnd = markerEndAt(tokStart);
      if (mEnd !== -1) {
        return {
          span: {
            start,
            end: mEnd,
            text: afterBs ? REDACTED_SECRET_MARKER : `Bearer ${clean.slice(tokStart, mEnd)}`,
          },
          next: mEnd,
        };
      }
      if (startsCredentialAt(tokStart)) {
        return { span: { start, end: tokStart, text: afterBs ? "" : "Bearer " }, next: tokStart };
      }
      const tokEnd = bearerTokenEnd(tokStart);
      return {
        span: {
          start,
          end: tokEnd,
          text: afterBs ? REDACTED_SECRET_MARKER : `Bearer ${REDACTED_VALUE}`,
        },
        next: tokEnd,
      };
    }
    if (prevCur !== -1 && lastByBoundary) {
      const tokEnd = scanBareValue(cur);
      return {
        span: {
          start,
          end: tokEnd,
          text: afterBs ? REDACTED_SECRET_MARKER : `Bearer ${REDACTED_VALUE}`,
        },
        next: tokEnd,
      };
    }
    return { span: null, next: cur + 6 };
  };

  const pemSpans = hasPem ? findPemSpans(clean) : [];
  let pemIdx = 0;
  let pemEnd = -1;
  const urlSpans = collectUrlUserinfoSpans(clean, truncatedTail);
  const credSpans: RedactionSpan[] = [];
  let nextStrictTry = 0;
  let pairNamePos = -1;
  let pairValuePos = -1;
  let noCloseDQuote = -1;
  let noCloseSQuote = -1;
  let noCloseUnescaped = -1;
  let seenNonWs = false;
  let pendingCoarse: { readonly start: number; readonly end: number } | null = null;
  const wipeCoarseFrom = (pos: number): void => {
    let start = pos;
    while (start > 0 && clean.charCodeAt(start - 1) === 0x5c) start -= 1;
    while (credSpans.length > 0 && (credSpans[credSpans.length - 1]?.start ?? -1) >= start)
      credSpans.pop();
    credSpans.push({ start, end: len, text: REDACTED_SECRET_MARKER });
    pendingCoarse = null;
  };
  const decodeLoose = (raw: string): string => {
    const u = raw.includes("\\u")
      ? raw.replace(/\\u([0-9a-fA-F]{4})/g, (_m, h: string) =>
          String.fromCharCode(Number.parseInt(h, 16)),
        )
      : raw;
    return u.includes("\\") ? u.replaceAll("\\", "") : u;
  };
  const findQuoteClose = (pos: number, q: number, skipEscaped: boolean): number => {
    if (skipEscaped && q === 0x22 && (pos === 0 || clean.charCodeAt(pos - 1) !== 0x5c)) {
      if (noCloseUnescaped !== -1 && pos >= noCloseUnescaped) return -1;
      for (let p = pos + 1; p < len; p += clean.charCodeAt(p) === 0x5c ? 2 : 1) {
        if (clean.charCodeAt(p) === 0x22) return p;
      }
      noCloseUnescaped = pos;
      return -1;
    }
    const noClose = q === 0x22 ? noCloseDQuote : noCloseSQuote;
    const close =
      noClose !== -1 && pos >= noClose ? -1 : clean.indexOf(q === 0x22 ? '"' : "'", pos + 1);
    if (close === -1) {
      if (q === 0x22) noCloseDQuote = pos;
      else noCloseSQuote = pos;
    }
    return close;
  };
  const hasSecretPairNameAfter = (colonPos: number): boolean => {
    let vp = skipJsonWs(clean, colonPos + 1);
    while (vp < len && clean.charCodeAt(vp) === 0x5c) vp += 1;
    if (vp >= len) return false;
    const vq = clean.charCodeAt(vp);
    if (vq !== 0x22 && vq !== 0x27) return false;
    const vClose = findQuoteClose(vp, vq, true);
    if (
      vClose !== -1 &&
      classifyPairName(decodeLoose(clean.slice(vp + 1, vClose)), null).isRedactedOutput
    )
      return true;
    const near = findQuoteClose(vp, vq, false);
    return (
      near !== -1 &&
      near !== vClose &&
      classifyPairName(decodeLoose(clean.slice(vp + 1, near)), null).isRedactedOutput
    );
  };
  const probeLooseKey = (pos: number, close: number): number => {
    let after = close + 1;
    while (after < len && clean.charCodeAt(after) === 0x5c) after += 1;
    after = skipJsonWs(clean, after);
    if (after < len && clean.charCodeAt(after) === 0x22) after = skipJsonWs(clean, after + 1);
    if (after >= len || clean.charCodeAt(after) !== 0x3a) return -1;
    const valPos = skipJsonWs(clean, after + 1);
    LOOSE_MARKER_RE.lastIndex = valPos;
    if (LOOSE_MARKER_RE.test(clean)) return -1;
    const raw = clean.slice(pos + 1, close);
    const hasInnerBs = /\\[^\\]/.test(raw);
    const loose = decodeLoose(raw);
    if (!hasInnerBs && loose !== "name" && loose !== "key" && loose !== "value") return -1;
    const field = classifyDecodedJsonKey(loose, null);
    if (field >= FIELD_DIRECT_SECRET && hasInnerBs) {
      const lit = LOOSE_LITERAL_RE.exec(clean.slice(valPos, valPos + 40));
      if (lit !== null && (lit[1] !== undefined || field === FIELD_DIRECT_STRUCTURAL)) return -1;
      return pos;
    }
    if (field === FIELD_VALUE && pairValuePos === -1) pairValuePos = pos;
    if (field === FIELD_NAME_KEY && pairNamePos === -1 && hasSecretPairNameAfter(after))
      pairNamePos = pos;
    return pairNamePos !== -1 && pairValuePos !== -1 ? Math.min(pairNamePos, pairValuePos) : -1;
  };
  const probeLooseMemberAt = (pos: number, q: number): number => {
    const close = findQuoteClose(pos, q, true);
    if (close !== -1) {
      const hit = probeLooseKey(pos, close);
      if (hit !== -1) return hit;
    }
    const near = findQuoteClose(pos, q, false);
    return near !== -1 && near !== close ? probeLooseKey(pos, near) : -1;
  };
  let parityPos = 0;
  let parityVal = 0;
  const isDirtyHeaderLead = (pos: number): boolean => {
    if (pos <= 0) return false;
    const prevCh = clean.charCodeAt(pos - 1);
    if (prevCh === 0x2c || isIdentChar(prevCh)) return true;
    const lineStart = lf.start[lf.id[pos] ?? 0] ?? 0;
    if (parityPos < lineStart) {
      parityPos = lineStart;
      parityVal = 0;
    }
    while (parityPos < pos) {
      const pc = clean.charCodeAt(parityPos);
      if (pc === 0x0a) parityVal = 0;
      else if (pc === 0x22 && (parityPos === 0 || clean.charCodeAt(parityPos - 1) !== 0x5c))
        parityVal ^= 1;
      parityPos += 1;
    }
    return parityVal === 1;
  };
  const dirtyHeaderTailEnd = (endPos: number): number => {
    let after = runEndHorizWs(endPos);
    if (after >= len) return -1;
    let ac = clean.charCodeAt(after);
    if (ac === 0x0a || ac === 0x7b || ac === 0x5b) return -1;
    while (after < len && (ac === 0x7d || ac === 0x5d)) {
      after = runEndHorizWs(after + 1);
      if (after >= len) return -1;
      ac = clean.charCodeAt(after);
    }
    if (ac === 0x0a || ac === 0x7b || ac === 0x5b) return -1;
    if (ac === 0x2c) {
      after = runEndHorizWs(after + 1);
      if (
        after >= len ||
        clean.charCodeAt(after) === 0x0a ||
        clean.charCodeAt(after) === 0x7b ||
        clean.charCodeAt(after) === 0x22
      )
        return -1;
    }
    const lineEnd = realLineEnd[Math.max(0, Math.min(len - 1, after))] ?? len;
    return lineEnd > after ? lineEnd : -1;
  };
  const scanJwtAt = (pos: number): RedactionSpan | null => {
    const jwt = probeJwtAt(pos);
    if (jwt === null) return truncatedTail ? scanTruncatedJwtAt(pos) : null;
    let end = jwt.seg3End;
    for (let p = jwt.seg2End + 2; p < jwt.seg3End; p += 1) {
      if (getBoundary(boundaries, p) !== 0 && (startsCredentialAt(p) || probeJwtAt(p) !== null)) {
        end = p;
        break;
      }
    }
    return { start: pos, end, text: REDACTED_JWT_MARKER };
  };
  let i = 0;

  while (i < len) {
    if (pendingCoarse !== null && i >= pendingCoarse.start) {
      credSpans.push({
        start: pendingCoarse.start,
        end: pendingCoarse.end,
        text: REDACTED_SECRET_MARKER,
      });
      i = Math.max(i + 1, pendingCoarse.end);
      pendingCoarse = null;
      continue;
    }
    while (pemIdx < pemSpans.length && (pemSpans[pemIdx]?.end ?? 0) <= i) pemIdx += 1;
    const activePem = pemIdx < pemSpans.length ? pemSpans[pemIdx] : undefined;
    if (activePem !== undefined && i >= activePem.start) {
      seenNonWs = true;
      credSpans.push({ start: activePem.start, end: activePem.end, text: REDACTED_SECRET_MARKER });
      i = activePem.end;
      pemEnd = i;
      pemIdx += 1;
      continue;
    }
    const ch = clean.charCodeAt(i);
    const atDocStart = !seenNonWs;
    if (!isJsonWs(ch)) seenNonWs = true;
    const isCleanQuoteLead =
      ch === 0x22 &&
      (i === 0 || (clean.charCodeAt(i - 1) !== 0x5c && !isIdentChar(clean.charCodeAt(i - 1))));
    if (
      pendingCoarse === null &&
      i >= nextStrictTry &&
      (ch === 0x7b || ch === 0x5b || isCleanQuoteLead)
    ) {
      const jr = tryStrictJsonAt(clean, boundaries, i, truncatedTail, depth, atDocStart);
      if (jr.ok) {
        if (jr.hadHeaderKey && isDirtyHeaderLead(i)) {
          const lineEnd = realLineEnd[Math.max(0, Math.min(len - 1, jr.end - 1))] ?? len;
          credSpans.push({
            start: i,
            end: Math.max(jr.end, lineEnd),
            text: REDACTED_HEADER_MARKER,
          });
          i = Math.max(jr.end, lineEnd);
          continue;
        }
        for (const s of jr.spans) credSpans.push(s);
        const tailEnd = jr.hadHeaderKey ? dirtyHeaderTailEnd(jr.end) : -1;
        if (tailEnd !== -1) {
          const afterWs = runEndHorizWs(jr.end);
          credSpans.push({ start: afterWs, end: tailEnd, text: REDACTED_SECRET_MARKER });
          i = Math.max(jr.end, tailEnd);
          continue;
        }
        i = Math.max(i + 1, jr.end);
        continue;
      }
      const errCh = jr.errPos < len ? clean.charCodeAt(jr.errPos) : -1;
      nextStrictTry = errCh === 0x7b || errCh === 0x5b ? jr.errPos : Math.max(i + 1, jr.errPos);
      if (jr.firstSecretPos !== -1) {
        pendingCoarse = { start: jr.firstSecretPos, end: len };
      }
    }
    if (pendingCoarse === null && (ch === 0x22 || ch === 0x27)) {
      const wipePos = probeLooseMemberAt(i, ch);
      if (wipePos !== -1) {
        wipeCoarseFrom(wipePos);
        break;
      }
    }
    const tokStartOk = i === pemEnd || isTokenStart(i);
    if (!tokStartOk && !(isBearerStart(i) && hasBearerSep(i))) {
      i += 1;
      continue;
    }
    if (tokStartOk) {
      const km = parseKeyAt(i, false);
      const end = km !== null && km.spanStart <= (nextCredential[i] ?? len) ? redactionEnd(km) : -1;
      if (km !== null && end !== -1) {
        let spanStart = km.spanStart;
        const valPos =
          km.kind === KEY_KIND_HEADER &&
          km.sep === ":" &&
          hasBooleanPredicatePrefix(clean, km.runStart, km.runEnd)
            ? runEndWs(km.sepEnd)
            : -1;
        const bLen = valPos !== -1 ? matchBareBoolLen(clean, valPos) : 0;
        const after = bLen > 0 ? valPos + bLen : -1;
        const tailStart =
          after !== -1 && after < end && clean.charCodeAt(after) === 0x3b
            ? runEndHorizWs(after + 1)
            : end;
        if (tailStart < end) spanStart = tailStart;
        credSpans.push({
          start: spanStart,
          end,
          text: km.kind === KEY_KIND_HEADER ? REDACTED_HEADER_MARKER : REDACTED_SECRET_MARKER,
        });
        i = Math.max(i + 1, end);
        continue;
      }
    }
    if (isBearerStart(i) && hasBearerSep(i)) {
      const bRes = scanStandaloneBearer(i);
      if (bRes.span !== null) credSpans.push(bRes.span);
      i = bRes.next;
      continue;
    }
    const jwtSpan = tokStartOk ? scanJwtAt(i) : null;
    if (jwtSpan !== null) {
      credSpans.push(jwtSpan);
      i = jwtSpan.end;
      continue;
    }
    i += 1;
  }
  if (pendingCoarse !== null)
    credSpans.push({
      start: pendingCoarse.start,
      end: pendingCoarse.end,
      text: REDACTED_SECRET_MARKER,
    });

  const merged = mergeRedactionSpansLinear(clean, urlSpans, credSpans);
  return credSpans.length === 0 || !merged.includes("://")
    ? merged
    : applyFinalUrlUserinfoPass(merged, truncatedTail);
}

/**
 * Runs the full Stage 0–3 secret scrubber over free-form text.
 * Set `opts.truncatedTail` when the input was truncated mid-stream so trailing incomplete tokens fail closed.
 */
export function scrubSecretStrings(
  raw: string,
  opts?: { readonly truncatedTail?: boolean },
): string {
  const normalized = normalizeWithBoundaries(raw, true);
  return scrubNormalizedText(
    normalized.clean,
    normalized.boundaries,
    opts?.truncatedTail === true,
    0,
    false,
  );
}
