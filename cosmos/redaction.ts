// Pure root-leaf module: zero runtime imports (local or external).
// 4-stage O(N) structured redaction engine for ANSI/control normalization, PEM blocks,
// structured text secrets (JSON/containers/YAML/HTTP headers/Bearer/JWT), and object trees.

export const MAX_REDACT_DEPTH = 32;
export const MAX_ERROR_SNIPPET_CHARS = 300;
export const REDACTED_VALUE = "[REDACTED]";
export const REDACTION_MARKER_RE = /\[(?:REDACTED(?:_(?:HEADER|SECRET|JWT))?|TRUNCATED_DEPTH)\]/;
export const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
export const SINGLE_LINE_DISALLOWED_RE = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/u;

const REDACTED_SECRET_MARKER = "[REDACTED_SECRET]";
const REDACTED_HEADER_MARKER = "[REDACTED_HEADER]";
const REDACTED_JWT_MARKER = "[REDACTED_JWT]";
const TRUNCATED_DEPTH_MARKER = "[TRUNCATED_DEPTH]";
const MAX_CONTAINER_DEPTH = 64;

const BOUNDARY_SOFT = 1;
const BOUNDARY_HARD = 2;
const EMPTY_BOUNDARIES = new Uint8Array(0);

const FORMAT_CHAR_RE = /^[\p{Cf}\p{Default_Ignorable_Code_Point}]$/u;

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

export const REDACTED_SECRET_KEYS: Readonly<Record<string, true>> = Object.freeze({
  secret: true,
  token: true,
  signingsecret: true,
  webhooksecret: true,
  bearertoken: true,
  routingkey: true,
  webhookid: true,
  authorization: true,
  xapikey: true,
  apikey: true,
  password: true,
  accesstoken: true,
  refreshtoken: true,
  clientsecret: true,
  installtoken: true,
  certificatepem: true,
  jwksjson: true,
});

const FORBIDDEN_CONFIG_SECRET_KEYS: Readonly<Record<string, true>> = Object.freeze({
  authheader: true,
  pat: true,
  envvarupserts: true,
  environmentvariables: true,
  envvars: true,
});

const SECRET_LIKE_KEY_RE =
  /(secret|token|password|passwd|passphrase|apikey|privatekey|routingkey|authorization|credential|oauth|bearer|signing|webhookurl|certificatepem|jwks)/;

const KEY_KIND_NONE = 0;
const KEY_KIND_HEADER = 1;
const KEY_KIND_SCALAR = 2;
const KEY_KIND_STRUCTURAL = 3;

type KeyKind = 0 | 1 | 2 | 3;

const HEADER_NAMES: readonly string[] = [
  "proxy-authorization",
  "authorization",
  "x-auth-token",
  "set-cookie",
  "x-api-key",
  "cookie",
];

const SCALAR_SUFFIX_RE =
  /(?:token|api[_-]?key|secret|password|passwd|passphrase|(?:private|secret|access|signing|encryption|routing)[_-]?key|webhook[_-]?id|certificate[_-]?pem|jwks[_-]?json|credential)(?:[_-]?[0-9]{1,4})?$/i;

const STRUCTURAL_SUFFIX_RE =
  /(?:tokens|secrets|passwords|credentials|jwks|(?:api|private|secret|access|signing|encryption|routing)[_-]?keys)(?:[_-]?[0-9]{1,4})?$/i;

const PEM_BEGIN_MARKER = "-----BEGIN ";
const PEM_END_MARKER = "-----END ";
const PEM_TRAILER = "-----";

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

function getBoundary(boundaries: Uint8Array, index: number): number {
  return index >= 0 && index < boundaries.length ? boundaries[index] ?? 0 : 0;
}

function isPurePrintableAscii(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if ((code < 0x20 || code > 0x7e) && code !== 0x0a && code !== 0x09) {
      return false;
    }
  }
  return true;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isIdentChar(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f ||
    code === 0x2d
  );
}

function isQuotedKeyChar(code: number): boolean {
  return isIdentChar(code) || code === 0x2e || code === 0x20;
}

function isHorizWs(code: number): boolean {
  return code === 0x20 || code === 0x09;
}

function isIndicatorChar(code: number): boolean {
  return code === 0x2b || code === 0x2d || (code >= 0x30 && code <= 0x39);
}

// Matches ECMAScript regex \s (WhiteSpace + LineTerminator).
function isSpace(code: number): boolean {
  if (code <= 0x20) {
    return code === 0x20 || (code >= 0x09 && code <= 0x0d);
  }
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

function isBareStop(code: number): boolean {
  return isSpace(code) || code === 0x2c || code === 0x3b || code === 0x7d || code === 0x5d;
}

function isSchemeBodyChar(code: number): boolean {
  return (
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x2b ||
    code === 0x2d ||
    code === 0x2e
  );
}

function endsWithAsciiCI(text: string, start: number, end: number, suffixLower: string): boolean {
  const sLen = suffixLower.length;
  if (end - start < sLen) return false;
  const off = end - sLen;
  for (let k = 0; k < sLen; k++) {
    if ((text.charCodeAt(off + k) | 0x20) !== suffixLower.charCodeAt(k)) return false;
  }
  return true;
}

interface UrlAuthorityInfo {
  readonly authStart: number;
  readonly redactEnd: number;
}

interface RedactionSpan {
  readonly start: number;
  readonly end: number;
  readonly text: string;
}

// Linear URL authority parser for redaction (A-1/A-3).
function parseUrlAuthorityAt(text: string, sepIdx: number): UrlAuthorityInfo | null {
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
  while (schemeStart > 0 && isSchemeBodyChar(text.charCodeAt(schemeStart - 1))) {
    schemeStart -= 1;
  }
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
    ) {
      break;
    }
    if (
      ac === 0x3a &&
      authEnd + 2 < len &&
      text.charCodeAt(authEnd + 1) === 0x2f &&
      text.charCodeAt(authEnd + 2) === 0x2f
    ) {
      while (authEnd > authStart && isSchemeBodyChar(text.charCodeAt(authEnd - 1))) {
        authEnd -= 1;
      }
      break;
    }
    if (ac === 0x40) lastAt = authEnd;
    else if (ac === 0x3a && firstColon === -1) firstColon = authEnd;
    authEnd += 1;
  }
  if (lastAt !== -1) {
    const hasDisallowedUserinfo = isHttp
      ? lastAt >= authStart
      : firstColon !== -1 && firstColon < lastAt;
    const shouldRedact =
      hasDisallowedUserinfo &&
      lastAt > authStart &&
      text.slice(authStart, lastAt) !== REDACTED_SECRET_MARKER;
    return {
      authStart,
      redactEnd: shouldRedact ? lastAt : -1,
    };
  }
  if (authStart < authEnd && text.charCodeAt(authStart) === 0x5b) {
    // Leave bracketed IPv6 hosts untouched without scanning past authEnd.
    return {
      authStart,
      redactEnd: -1,
    };
  }
  let hostEnd = authStart;
  while (hostEnd < authEnd) {
    const hc = text.charCodeAt(hostEnd);
    if (
      hc === 0x2c ||
      hc === 0x3b ||
      hc === 0x29 ||
      hc === 0x5d ||
      hc === 0x7d ||
      hc === 0x2a
    ) {
      break;
    }
    hostEnd += 1;
  }
  let redactEnd = -1;
  if (authStart < hostEnd) {
    if (firstColon !== -1 && firstColon < hostEnd) {
      // Fail closed on non-numeric host:secret authorities in any scheme; keep numeric ports unless clipped.
      const afterColon = text.slice(firstColon + 1, hostEnd);
      if (!/^(?:\d{1,5}[:.]?)?$/.test(afterColon)) {
        redactEnd = hostEnd;
      }
    } else if (isHttp) {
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
      if (hasEllipsis || hostEnd === len) {
        const bareHost = text.slice(authStart, bareEnd);
        if (
          bareHost.length > 0 &&
          bareHost.toLowerCase() !== "localhost" &&
          !bareHost.includes(".")
        ) {
          redactEnd = hostEnd;
        }
      }
    }
  }
  return {
    authStart,
    redactEnd,
  };
}

function isPrevContainerChar(code: number): boolean {
  return (
    code === 0x7b ||
    code === 0x5b ||
    code === 0x2c ||
    code === 0x3a ||
    code === 0x3d ||
    code === 0x28
  );
}

function isC0OrC1Control(code: number): boolean {
  return (
    (code >= 0x00 && code <= 0x08) ||
    (code >= 0x0e && code <= 0x1f) ||
    (code >= 0x7f && code <= 0x9f)
  );
}

function normalizeWithBoundaries(raw: string, stripFormatAndLineSeps: boolean): NormalizedText {
  const len = raw.length;
  if (len === 0 || isPurePrintableAscii(raw)) {
    return { clean: raw, boundaries: EMPTY_BOUNDARIES };
  }

  const out: string[] = [];
  let outLen = 0;
  let runStart = -1;
  const boundaries = new Uint8Array(len + 1);
  const csiStack: CsiFrame[] = [];
  let oscCheckedUntil = 0;

  const flushRun = (end: number): void => {
    if (runStart !== -1 && end > runStart) {
      out.push(raw.slice(runStart, end));
    }
    runStart = -1;
  };

  const setBoundary = (bit: number): void => {
    boundaries[outLen] = (boundaries[outLen] ?? 0) | bit;
  };

  // Amortized forward scan for OSC terminators (BEL, ESC \, or 0x9c before another ESC / 0x9d).
  const skipOsc = (start: number): number => {
    if (start < oscCheckedUntil) return start;
    let stopAt = len;
    for (let p = start; p < len; p++) {
      const ch = raw.charCodeAt(p);
      if (ch === 0x07 || ch === 0x9c) return p + 1;
      if (ch === 0x1b) {
        if (p + 1 < len && raw.charCodeAt(p + 1) === 0x5c) return p + 2;
        stopAt = p;
        break;
      }
      if (ch === 0x9d) {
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
      const next = i + 1 < len ? raw.charCodeAt(i + 1) : -1;

      // CSI: ESC [
      if (next === 0x5b) {
        csiStack.push({ outOffset: outLen, outArrayLen: out.length, state: 0, needsParamAfterNested: false });
        setBoundary(BOUNDARY_SOFT);
        out.push("[");
        outLen += 1;
        i += 2;
        continue;
      }

      // OSC: ESC ]
      if (next === 0x5d) {
        csiStack.length = 0;
        setBoundary(BOUNDARY_SOFT);
        i = skipOsc(i + 2);
        continue;
      }

      // Charset designator: ESC [()*+] [0-9A-Z] when next char is not [A-Za-z].
      if (
        (next === 0x28 || next === 0x29 || next === 0x2a || next === 0x2b) &&
        i + 2 < len
      ) {
        const desig = raw.charCodeAt(i + 2);
        const after = i + 3 < len ? raw.charCodeAt(i + 3) : -1;
        if (
          ((desig >= 0x30 && desig <= 0x39) || (desig >= 0x41 && desig <= 0x5a)) &&
          !isAsciiLetter(after)
        ) {
          csiStack.length = 0;
          setBoundary(BOUNDARY_SOFT);
          i += 3;
          continue;
        }
      }

      // 2-byte ESC: \x1b[@-Z\\-_] (']' and '[' handled above)
      if ((next >= 0x40 && next <= 0x5a) || (next >= 0x5c && next <= 0x5f)) {
        csiStack.length = 0;
        setBoundary(BOUNDARY_SOFT);
        i += 2;
        continue;
      }

      // Bare/unrecognized ESC: drop as control char.
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT);
      i += 1;
      continue;
    }

    // 8-bit C1 CSI: \x9b acts as CSI only when followed by [0-?] or bare 'm'.
    if (code === 0x9b) {
      flushRun(i);
      const next = i + 1 < len ? raw.charCodeAt(i + 1) : -1;
      if ((next >= 0x30 && next <= 0x3f) || next === 0x6d) {
        csiStack.push({ outOffset: outLen, outArrayLen: out.length, state: 0, needsParamAfterNested: false });
        setBoundary(BOUNDARY_SOFT);
        i += 1;
        continue;
      }
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT);
      i += 1;
      continue;
    }

    // 8-bit C1 OSC: \x9d
    if (code === 0x9d) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT);
      i = skipOsc(i + 1);
      continue;
    }

    // \r\n -> \n (real newline, no boundary bit)
    if (code === 0x0d && i + 1 < len && raw.charCodeAt(i + 1) === 0x0a) {
      flushRun(i);
      csiStack.length = 0;
      out.push("\n");
      outLen += 1;
      i += 2;
      continue;
    }

    // Standalone hard line-break controls: \r, \v, \f, \x85
    if (code === 0x0d || code === 0x0b || code === 0x0c || code === 0x85) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT | BOUNDARY_HARD);
      i += 1;
      continue;
    }

    // Unicode line/paragraph separators (dropped only in display/redaction mode)
    if (stripFormatAndLineSeps && (code === 0x2028 || code === 0x2029)) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT | BOUNDARY_HARD);
      i += 1;
      continue;
    }

    // Remaining C0/C1/DEL controls
    if (isC0OrC1Control(code)) {
      flushRun(i);
      csiStack.length = 0;
      setBoundary(BOUNDARY_SOFT);
      i += 1;
      continue;
    }

    // Handle full UTF-16 code points for Unicode format / default-ignorable characters.
    if (code >= 0x80) {
      csiStack.length = 0;
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
        const low = raw.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          if (stripFormatAndLineSeps && FORMAT_CHAR_RE.test(raw.slice(i, i + 2))) {
            flushRun(i);
            setBoundary(BOUNDARY_SOFT);
          } else {
            if (runStart === -1) runStart = i;
            outLen += 2;
          }
          i += 2;
          continue;
        }
      }
      if (
        stripFormatAndLineSeps &&
        ((code >= 0xd800 && code <= 0xdfff) ||
          isCommonFormatOrIgnorable(code) ||
          FORMAT_CHAR_RE.test(raw.charAt(i)))
      ) {
        flushRun(i);
        setBoundary(BOUNDARY_SOFT);
      } else {
        if (runStart === -1) runStart = i;
        outLen += 1;
      }
      i += 1;
      continue;
    }

    // Printable ASCII, \n, or \t
    if (csiStack.length > 0) {
      const top = csiStack[csiStack.length - 1];
      if (top !== undefined) {
        if (code >= 0x30 && code <= 0x3f) {
          if (top.state === 0) {
            top.needsParamAfterNested = false;
            out.push(raw.charAt(i));
            outLen += 1;
          } else {
            csiStack.length = 0;
            out.push(raw.charAt(i));
            outLen += 1;
          }
        } else if (code >= 0x20 && code <= 0x2f) {
          if (top.needsParamAfterNested) {
            csiStack.length = 0;
          } else {
            top.state = 1;
          }
          out.push(raw.charAt(i));
          outLen += 1;
        } else if (code >= 0x40 && code <= 0x7e) {
          if (top.needsParamAfterNested) {
            csiStack.length = 0;
            out.push(raw.charAt(i));
            outLen += 1;
          } else {
            const prevLen = outLen;
            out.length = top.outArrayLen;
            outLen = top.outOffset;
            boundaries.fill(0, top.outOffset + 1, prevLen + 1);
            boundaries[top.outOffset] = (boundaries[top.outOffset] ?? 0) | BOUNDARY_SOFT;
            csiStack.pop();
            const outer = csiStack.length > 0 ? csiStack[csiStack.length - 1] : undefined;
            if (outer !== undefined) {
              if (outer.state === 0) {
                outer.needsParamAfterNested = true;
              } else {
                csiStack.length = 0;
              }
            }
          }
        } else {
          csiStack.length = 0;
          out.push(raw.charAt(i));
          outLen += 1;
        }
      } else {
        out.push(raw.charAt(i));
        outLen += 1;
      }
      i += 1;
      continue;
    }

    if (runStart === -1) runStart = i;
    outLen += 1;
    i += 1;
  }

  flushRun(len);
  return {
    clean: out.join(""),
    boundaries: boundaries.subarray(0, outLen + 1),
  };
}

function replaceSpansWithBoundaries(
  clean: string,
  boundaries: Uint8Array,
  spans: readonly TextSpan[],
): NormalizedText {
  if (spans.length === 0) return { clean, boundaries };

  let totalLen = clean.length;
  for (const span of spans) {
    totalLen += span.replacement.length - (span.end - span.start);
  }

  const outParts: string[] = [];
  const outBoundaries = new Uint8Array(totalLen + 1);
  let cursor = 0;
  let outPos = 0;

  for (const span of spans) {
    if (span.start > cursor) {
      outParts.push(clean.slice(cursor, span.start));
      for (let j = cursor; j < span.start; j++) {
        outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, j);
        outPos += 1;
      }
    }
    // Preserve boundary bits at both edges of each replacement.
    outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, span.start);
    outParts.push(span.replacement);
    outPos += span.replacement.length;
    outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, span.end);
    cursor = span.end;
  }

  if (cursor < clean.length) {
    outParts.push(clean.slice(cursor));
    for (let j = cursor; j <= clean.length; j++) {
      outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, j);
      outPos += 1;
    }
  } else {
    outBoundaries[outPos] = (outBoundaries[outPos] ?? 0) | getBoundary(boundaries, clean.length);
  }

  return {
    clean: outParts.join(""),
    boundaries: outBoundaries,
  };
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

function scrubPemBlocksWithBoundaries(clean: string, boundaries: Uint8Array): NormalizedText {
  const spans = findPemSpans(clean);
  if (spans.length === 0) return { clean, boundaries };
  return replaceSpansWithBoundaries(clean, boundaries, spans);
}

// Strips ANSI escape sequences and non-printable control characters while preserving \n, \t,
// \u2028, \u2029, and Unicode format characters.
export function stripControlChars(text: string): string {
  return normalizeWithBoundaries(text, false).clean;
}

export function sanitizeForDisplay(text: string): string {
  return normalizeWithBoundaries(text, true).clean;
}

// Linear-time index scan redacting each PEM block (including truncated blocks through end of input).
export function scrubPemBlocks(input: string): string {
  const spans = findPemSpans(input);
  if (spans.length === 0) return input;
  return replaceSpansWithBoundaries(input, EMPTY_BOUNDARIES, spans).clean;
}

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
    if (
      hStart !== runStart &&
      getBoundary(boundaries, hStart) === 0 &&
      clean.charCodeAt(hStart - 1) !== 0x2d
    ) {
      continue;
    }
    let matched = true;
    for (let k = 0; k < hLen; k++) {
      const ch = clean.charCodeAt(hStart + k);
      const lower = ch >= 0x41 && ch <= 0x5a ? ch | 0x20 : ch;
      if (lower !== header.charCodeAt(k)) {
        matched = false;
        break;
      }
    }
    if (matched) return hStart;
  }
  return -1;
}

interface SuffixClassification {
  readonly kind: KeyKind;
  readonly matchStart: number;
}

const NONE_CLASSIFICATION: SuffixClassification = { kind: KEY_KIND_NONE, matchStart: -1 };

function classifyIdentRun(
  clean: string,
  boundaries: Uint8Array,
  runStart: number,
  runEnd: number,
): SuffixClassification {
  const headerStart = matchHeaderSuffixStart(clean, boundaries, runStart, runEnd);
  if (headerStart !== -1) {
    return { kind: KEY_KIND_HEADER, matchStart: headerStart };
  }
  const tailStart = Math.max(runStart, runEnd - 32);
  const tail = clean.slice(tailStart, runEnd);
  const scalarMatch = SCALAR_SUFFIX_RE.exec(tail);
  if (scalarMatch !== null) {
    return { kind: KEY_KIND_SCALAR, matchStart: tailStart + scalarMatch.index };
  }
  const structMatch = STRUCTURAL_SUFFIX_RE.exec(tail);
  if (structMatch !== null) {
    return { kind: KEY_KIND_STRUCTURAL, matchStart: tailStart + structMatch.index };
  }
  return NONE_CLASSIFICATION;
}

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
  if (end <= pos + 1) {
    memo[pos] = end;
  } else {
    memo.fill(end, pos, end);
  }
  return end;
}

function scanDoubleQuoted(
  clean: string,
  openQuotePos: number,
  openBackslashes: number,
  bsMemo: Int32Array,
): number {
  const len = clean.length;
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
    if (ch === 0x22) {
      if (bs % mod === openBackslashes) {
        return p + 1;
      }
      bs = 0;
      p += 1;
      continue;
    }
    bs = 0;
    p += 1;
  }
  return len;
}

function scanSingleQuoted(clean: string, openQuotePos: number, bsMemo: Int32Array): number {
  const len = clean.length;
  if (openQuotePos + 1 < len && clean.charCodeAt(openQuotePos + 1) === 0x27) {
    if (openQuotePos + 2 >= len || clean.charCodeAt(openQuotePos + 2) !== 0x27) {
      return openQuotePos + 2;
    }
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
      if ((k & 1) === 1 && ((bs & 1) === 0 || k >= 3)) {
        return q;
      }
      bs = 0;
      p = q;
      continue;
    }
    bs = 0;
    p += 1;
  }
  return len;
}

interface ContainerResult {
  readonly end: number;
  readonly completed: boolean;
}

function scanContainer(clean: string, start: number, bsMemo: Int32Array): ContainerResult {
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
      const b = bsEnd - p;
      if (bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
        const qEnd = scanDoubleQuoted(clean, bsEnd, b, bsMemo);
        if (qEnd >= len && clean.charCodeAt(len - 1) !== 0x22) {
          return { end: len, completed: false };
        }
        prevNonWs = 0x22;
        p = qEnd;
        continue;
      }
      prevNonWs = 0x5c;
      p = bsEnd;
      continue;
    }
    if (ch === 0x22) {
      const qEnd = scanDoubleQuoted(clean, p, 0, bsMemo);
      if (qEnd >= len && clean.charCodeAt(len - 1) !== 0x22) {
        return { end: len, completed: false };
      }
      prevNonWs = 0x22;
      p = qEnd;
      continue;
    }
    if (ch === 0x27 && isPrevContainerChar(prevNonWs)) {
      const qEnd = scanSingleQuoted(clean, p, bsMemo);
      if (qEnd >= len && clean.charCodeAt(len - 1) !== 0x27) {
        return { end: len, completed: false };
      }
      prevNonWs = 0x27;
      p = qEnd;
      continue;
    }
    if (ch === 0x7b || ch === 0x5b) {
      stack.push(ch === 0x7b ? 0x7d : 0x5d);
      if (stack.length > MAX_CONTAINER_DEPTH) {
        return { end: len, completed: false };
      }
      prevNonWs = ch;
      p += 1;
      continue;
    }
    if (ch === 0x7d || ch === 0x5d) {
      if (stack[stack.length - 1] !== ch) {
        return { end: len, completed: false };
      }
      stack.pop();
      prevNonWs = ch;
      p += 1;
      continue;
    }
    prevNonWs = ch;
    p += 1;
  }

  return { end: p, completed: stack.length === 0 };
}

function matchSeparatorAt(clean: string, pos: number): string | null {
  const len = clean.length;
  if (pos >= len) return null;
  const ch = clean.charCodeAt(pos);
  if (ch === 0x3a) {
    if (pos + 1 < len && clean.charCodeAt(pos + 1) === 0x3d) return ":=";
    return ":";
  }
  if (ch === 0x3d) {
    if (pos + 1 < len) {
      const next = clean.charCodeAt(pos + 1);
      if (next === 0x3e) return "=>";
      if (next === 0x3d) return "==";
    }
    return "=";
  }
  return null;
}

const REDACTION_MARKERS: readonly string[] = [
  REDACTED_SECRET_MARKER,
  REDACTED_HEADER_MARKER,
  REDACTED_JWT_MARKER,
  REDACTED_VALUE,
];

function isBareContChar(code: number): boolean {
  return (
    isIdentChar(code) ||
    code === 0x2e ||
    code === 0x7e ||
    code === 0x2b ||
    code === 0x2f ||
    code === 0x3d
  );
}

function isRedactionMarkerAt(clean: string, pos: number): number {
  if (pos >= clean.length || clean.charCodeAt(pos) !== 0x5b) return -1;
  for (const marker of REDACTION_MARKERS) {
    if (clean.startsWith(marker, pos)) return pos + marker.length;
  }
  return -1;
}

function matchBearerWord(clean: string, pos: number): boolean {
  if (pos + 6 > clean.length) return false;
  return (
    (clean.charCodeAt(pos) | 0x20) === 0x62 &&
    (clean.charCodeAt(pos + 1) | 0x20) === 0x65 &&
    (clean.charCodeAt(pos + 2) | 0x20) === 0x61 &&
    (clean.charCodeAt(pos + 3) | 0x20) === 0x72 &&
    (clean.charCodeAt(pos + 4) | 0x20) === 0x65 &&
    (clean.charCodeAt(pos + 5) | 0x20) === 0x72
  );
}

function scanStructuredSecrets(clean: string, boundaries: Uint8Array): string {
  const len = clean.length;
  if (len === 0) return clean;
  const hasJwtOrBearer =
    (clean.includes("eyJ") && clean.includes(".")) || /bearer/i.test(clean);
  if (!hasJwtOrBearer && !clean.includes(":") && !clean.includes("=")) {
    return clean;
  }

  // Monotonic run-end caches.
  const identMemo = new Int32Array(len).fill(-1);
  const quotedKeyMemo = new Int32Array(len).fill(-1);
  const tagMemo = new Int32Array(len).fill(-1);
  const bsMemo = new Int32Array(len).fill(-1);
  const indicatorMemo = new Int32Array(len).fill(-1);
  const wsMemo = new Int32Array(len).fill(-1);
  const horizWsMemo = new Int32Array(len).fill(-1);

  // Previous HARD boundary index <= i (or -1).
  const prevHard = new Int32Array(len + 1);
  let lastHard = -1;
  for (let i = 0; i <= len; i++) {
    if ((getBoundary(boundaries, i) & BOUNDARY_HARD) !== 0) lastHard = i;
    prevHard[i] = lastHard;
  }

  // Real '\n' line end for every position (used by HTTP Header lines under B-1).
  const realLineEnd = new Int32Array(len + 1);
  let curRealEnd = len;
  realLineEnd[len] = len;
  for (let i = len - 1; i >= 0; i--) {
    if (clean.charCodeAt(i) === 0x0a) curRealEnd = i;
    realLineEnd[i] = curRealEnd;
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

  const buildLines = (splitHard: boolean): LineTable => {
    const start: number[] = [];
    const end: number[] = [];
    const id = new Int32Array(len + 1);
    let lStart = 0;
    let cur = 0;
    for (let i = 0; i <= len; i++) {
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

    for (let l = 0; l < n; l++) {
      const s = start[l] ?? 0;
      const e = end[l] ?? len;
      let p = s;
      while (p < e && isHorizWs(clean.charCodeAt(p))) p += 1;
      first[l] = p;
      indent[l] = p - s;
      // Blank means only \s characters, matching runEndWs (P-1).
      if (getRunEnd(clean, p, wsMemo, isSpace) >= e) {
        blank[l] = 1;
        yamlPrefixEnd[l] = p;
      } else if (clean.charCodeAt(p) === 0x23) {
        comment[l] = 1;
        yamlPrefixEnd[l] = p;
      } else {
        if (clean.charCodeAt(p) === 0x2d && (p + 1 === e || isHorizWs(clean.charCodeAt(p + 1)))) {
          dash[l] = 1;
        }
        // Advance past repeated YAML sequence item prefixes ("- " with optional horiz ws).
        let yp = p;
        while (yp + 1 < e && clean.charCodeAt(yp) === 0x2d && isHorizWs(clean.charCodeAt(yp + 1))) {
          yp += 1;
          while (yp < e && isHorizWs(clean.charCodeAt(yp))) yp += 1;
        }
        yamlPrefixEnd[l] = yp;
        if (!splitHard) {
          for (let k = p; k < e; k++) {
            const kc = clean.charCodeAt(k);
            if (kc === 0x3b || kc === 0x2c) {
              hasHeaderDelim[l] = 1;
              break;
            }
          }
        }
      }
    }

    const nextContent = new Int32Array(n).fill(-1);
    const nextNonBlank = new Int32Array(n).fill(-1);
    let lastContent = -1;
    let lastNonBlank = -1;
    for (let l = n - 1; l >= 0; l--) {
      nextContent[l] = lastContent;
      nextNonBlank[l] = lastNonBlank;
      if (blank[l] === 0) {
        lastNonBlank = l;
        if (comment[l] === 0) lastContent = l;
      }
    }

    // Cell start[l] + c = end of the block at column c whose first line is l.
    const endPlain = new Int32Array(len + 1);
    const endSeq = new Int32Array(len + 1);
    const nextTaller = new Int32Array(n).fill(-1);
    for (let l = n - 1; l >= 0; l--) {
      if (blank[l] === 1) continue;
      const ind = indent[l] ?? 0;
      const s = start[l] ?? 0;
      const e = end[l] ?? len;
      let j = nextNonBlank[l] ?? -1;
      for (let c = 0; c <= ind; c++) {
        while (j !== -1 && comment[j] === 1 && (indent[j] ?? 0) <= c) j = nextTaller[j] ?? -1;
        if (j === -1) {
          endPlain[s + c] = e;
          endSeq[s + c] = e;
        } else {
          const jInd = indent[j] ?? 0;
          const cell = (start[j] ?? 0) + c;
          const deeper = jInd > c;
          endPlain[s + c] = deeper ? (endPlain[cell] ?? e) : e;
          endSeq[s + c] = deeper || (jInd === c && dash[j] === 1) ? (endSeq[cell] ?? e) : e;
        }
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
      suffix: new Map<number, YamlSuffixInfo>(),
      tags: new Map<number, TagChainInfo>(),
    };
  };

  // LF lines alone decide siblings, newline crossing, header ends, and literal keys;
  // HARD lines are only consulted to extend a YAML block (M-11).
  const lf = buildLines(false);
  const hard = lastHard === -1 ? lf : buildLines(true);

  const runEndIdent = (pos: number): number => getRunEnd(clean, pos, identMemo, isIdentChar);
  const runEndQuotedKey = (pos: number): number =>
    getRunEnd(clean, pos, quotedKeyMemo, (c) => c !== 0x0a && isQuotedKeyChar(c));
  const runEndBs = (pos: number): number => getRunEnd(clean, pos, bsMemo, (c) => c === 0x5c);
  const runEndWs = (pos: number): number => getRunEnd(clean, pos, wsMemo, isSpace);
  const runEndHorizWs = (pos: number): number => getRunEnd(clean, pos, horizWsMemo, isHorizWs);

  const isTokenStart = (pos: number): boolean =>
    pos === 0 || getBoundary(boundaries, pos) !== 0 || !isIdentChar(clean.charCodeAt(pos - 1));

  // Bearer may also follow '-' (e.g. --oauth2-bearer); '_' stays excluded (M-8).
  const isBearerStart = (pos: number): boolean => {
    if (pos === 0 || getBoundary(boundaries, pos) !== 0) return true;
    const prev = clean.charCodeAt(pos - 1);
    return !isIdentChar(prev) || prev === 0x2d;
  };

  const hasBearerSep = (pos: number): boolean => {
    const after = pos + 6;
    return (
      matchBearerWord(clean, pos) &&
      after < len &&
      (isSpace(clean.charCodeAt(after)) || getBoundary(boundaries, after) !== 0)
    );
  };

  const bearerHasToken = (pos: number): boolean => {
    if (!hasBearerSep(pos)) return false;
    const tok = runEndWs(pos + 6);
    return tok < len && !isBareStop(clean.charCodeAt(tok));
  };

  const isYamlPos = (t: LineTable, pos: number, lineIdx: number): boolean => {
    const first = t.first[lineIdx] ?? 0;
    const ypEnd = t.yamlPrefixEnd[lineIdx] ?? first;
    return pos === first || (pos > first && pos <= ypEnd && isHorizWs(clean.charCodeAt(pos - 1)));
  };

  const colOf = (t: LineTable, pos: number): number => {
    const lineIdx = t.id[pos] ?? 0;
    return isYamlPos(t, pos, lineIdx) ? pos - (t.start[lineIdx] ?? 0) : (t.indent[lineIdx] ?? 0);
  };

  // Caches
  const identClassCache = new Map<number, CachedIdentClass>();
  const jwtCache = new Map<number, JwtProbe | null>();
  const quotedKeyCache = new Map<number, KeyMatch | null>();
  const quoteEndCache = new Map<number, number>();
  // -1 = unset, 0 = false, 1 = true
  const hasValueCache = new Int8Array(len).fill(-1);

  const quoteEndAt = (
    pos: number,
    quotePos: number,
    quoteChar: number,
    openBs: number,
  ): number => {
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
    ) {
      return cached.cls;
    }
    const cls = classifyIdentRun(clean, boundaries, runStart, runEnd);
    identClassCache.set(runEnd, { runStart, cls });
    return cls;
  };

  const probeJwtAt = (pos: number): JwtProbe | null => {
    if (pos + 25 > len) return null;
    if (
      clean.charCodeAt(pos) !== 0x65 ||
      clean.charCodeAt(pos + 1) !== 0x79 ||
      clean.charCodeAt(pos + 2) !== 0x4a
    ) {
      return null;
    }
    const seg1End = runEndIdent(pos);
    if (seg1End - pos < 11) return null;
    let cached = jwtCache.get(seg1End);
    if (cached === undefined) {
      cached = null;
      if (seg1End < len && clean.charCodeAt(seg1End) === 0x2e) {
        const seg2Start = seg1End + 1;
        const seg2End = runEndIdent(seg2Start);
        if (seg2End - seg2Start >= 8 && seg2End < len && clean.charCodeAt(seg2End) === 0x2e) {
          const seg3Start = seg2End + 1;
          const seg3End = runEndIdent(seg3Start);
          if (seg3End - seg3Start >= 4) {
            cached = { seg2End, seg3End };
          }
        }
      }
      jwtCache.set(seg1End, cached);
    }
    return cached;
  };

  // Next index >= i where a Bearer token or JWT starts, or len (P-3, P-4).
  const nextCredential = new Int32Array(len + 1).fill(len);
  if (hasJwtOrBearer) {
    for (let k = 0, from = 0; k < len; k++) {
      const ch = clean.charCodeAt(k);
      if (ch !== 0x65 && ch !== 0x42 && ch !== 0x62) continue;
      if (probeJwtAt(k) !== null || (isBearerStart(k) && bearerHasToken(k))) {
        nextCredential.fill(k, from, k + 1);
        from = k + 1;
      }
    }
  }

  const parseQuotedKeyAt = (pos: number, ch: number): KeyMatch | null => {
    let openQuoteChar = 0;
    let openBs = 0;
    let identPos = pos;

    if (ch === 0x5c) {
      const bsEnd = runEndBs(pos);
      if (bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
        openQuoteChar = 0x22;
        openBs = bsEnd - pos;
        identPos = bsEnd + 1;
      } else {
        return null;
      }
    } else {
      openQuoteChar = ch;
      identPos = pos + 1;
    }

    // Quoted key: memoized single-line run of [A-Za-z0-9_. -] (M-2).
    const q = runEndQuotedKey(identPos);
    if (q === identPos) return null;
    let closeEnd = -1;
    if (openQuoteChar === 0x22) {
      if (openBs > 0) {
        const bsEnd = runEndBs(q);
        if (bsEnd - q === openBs && bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
          closeEnd = bsEnd + 1;
        }
      } else if (q < len && clean.charCodeAt(q) === 0x22) {
        closeEnd = q + 1;
      }
    } else if (q < len && clean.charCodeAt(q) === 0x27) {
      closeEnd = q + 1;
    }
    if (closeEnd === -1) return null;

    // Trim trailing spaces inside the quoted key and classify the trailing ident run.
    let keyEnd = q;
    while (keyEnd > identPos && clean.charCodeAt(keyEnd - 1) === 0x20) keyEnd -= 1;
    if (keyEnd === identPos) return null;
    let keyIdentStart = keyEnd;
    while (keyIdentStart > identPos && isIdentChar(clean.charCodeAt(keyIdentStart - 1))) {
      keyIdentStart -= 1;
    }
    if (keyIdentStart === keyEnd) return null;

    const sepStart = runEndWs(closeEnd);
    const sep = matchSeparatorAt(clean, sepStart);
    if (sep === null) return null;

    const cls = getIdentClass(keyIdentStart, keyEnd);

    const isEntryKey =
      hard.id[pos] === hard.id[sepStart] &&
      q <= (nextCredential[identPos] ?? len) &&
      !clean.slice(identPos, q).includes(" ");

    // Determine redacted span start (respecting HARD boundary inside ident run).
    let spanStart = pos;
    if (cls.kind !== KEY_KIND_NONE) {
      const hardIdx = prevHard[cls.matchStart] ?? -1;
      if (hardIdx > keyIdentStart) {
        spanStart = hardIdx;
      }
    }

    return {
      kind: cls.kind,
      spanStart,
      runStart: keyIdentStart,
      runEnd: keyEnd,
      sepStart,
      sepEnd: sepStart + sep.length,
      sep,
      hasClosingQuote: true,
      isEntryKey,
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

    // Unquoted identifier run (with optional closing quote).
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

    let spanStart = pos;
    if (cls.kind !== KEY_KIND_NONE) {
      const hardIdx = prevHard[cls.matchStart] ?? -1;
      if (hardIdx > pos) {
        spanStart = hardIdx;
      }
    }

    return {
      kind: cls.kind,
      spanStart,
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

  // M-3/M-7: Skip !tag and &anchor tokens only when followed by space, tab, or lineEnd;
  // memoize both token ends and tag chains.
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
      const e = Math.min(getRunEnd(clean, p + 1, tagMemo, (c) => !isBareStop(c)), lineEnd);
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
    if (afterSep >= lineEnd) {
      return { kind: "empty", pos: lineEnd, lastTag: -1, commentStart: -1 };
    }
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
    } else {
      const ch = clean.charCodeAt(p);
      if (ch === 0x7c || ch === 0x3e) {
        const q = Math.min(getRunEnd(clean, p + 1, indicatorMemo, isIndicatorChar), lineEnd);
        const afterInd = Math.min(runEndHorizWs(q), lineEnd);
        if (afterInd >= lineEnd || (clean.charCodeAt(afterInd) === 0x23 && afterInd > q)) {
          info = {
            kind: "indicator",
            pos: p,
            lastTag,
            commentStart: afterInd < lineEnd ? afterInd : -1,
          };
        } else {
          info = { kind: "plain", pos: p, lastTag, commentStart: -1 };
        }
      } else {
        info = { kind: "plain", pos: p, lastTag, commentStart: -1 };
      }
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

  // O(1) first-child line check (M-4, M-12).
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
    ) {
      return null;
    }
    const col = colOf(t, key.spanStart);
    const first = firstChildLine(t, t.id[key.sepStart] ?? 0, col, kind);
    return first === -1 ? null : { t, first, col, kind };
  };

  const hardBlock = (key: KeyMatch): BlockSpec | null =>
    hard === lf || key.kind === KEY_KIND_HEADER ? null : keyBlock(key, hard);

  // Shared next-value position using the separator's line; preserves B-5 same-line comments (M-9, M-10).
  const valueStart = (
    key: KeyMatch,
    block: BlockSpec | null,
  ): { readonly pos: number; readonly next: number; readonly crossed: boolean } => {
    const line = lf.id[key.sepStart] ?? 0;
    let p = key.sepEnd;
    if (key.sep === ":") {
      const info = yamlSuffix(lf, key);
      if (info.commentStart !== -1 && block === null) {
        return { pos: info.commentStart, next: -1, crossed: false };
      }
      p = info.commentStart === -1 || info.kind === "indicator" ? info.pos : (lf.end[line] ?? len);
    }
    p = runEndWs(p);
    if (p >= len || (lf.id[p] ?? 0) === line) return { pos: p, next: -1, crossed: false };
    const next = lf.nextContent[line] ?? -1;
    return { pos: next === -1 ? p : runEndWs(lf.first[next] ?? p), next, crossed: true };
  };

  // Returns true (sibling), false, or the structural KeyMatch whose verdict decides it (M-1, M-8).
  const rule4 = (lineIdx: number, outer: KeyMatch): boolean | KeyMatch => {
    const first = lf.first[lineIdx] ?? 0;
    if (
      outer.kind === KEY_KIND_HEADER &&
      outer.sep === "=" &&
      lf.hasHeaderDelim[lineIdx] === 1
    ) {
      return false;
    }
    const km = parseKeyAt(first, true);
    if (km === null || km.sep !== outer.sep || !km.isEntryKey) return false;
    if (outer.sep === ":") {
      if (km.sepEnd < len && !isSpace(clean.charCodeAt(km.sepEnd))) return false;
    } else if (outer.sep === "=") {
      if (km.sepEnd >= len) return false;
      const nc = clean.charCodeAt(km.sepEnd);
      if (nc === 0x3d || isSpace(nc)) return false;
    }
    if (km.kind === KEY_KIND_SCALAR || km.kind === KEY_KIND_HEADER) return false;
    if (km.kind === KEY_KIND_STRUCTURAL) return km;
    return true;
  };

  // Strictly non-recursive credential & marker helpers (M-1, M-8, M-13, M-17).
  const hasQuoteAt = (pos: number): boolean => {
    const ch = clean.charCodeAt(pos);
    if (ch === 0x22 || ch === 0x27) return true;
    if (ch === 0x5c) {
      const bsEnd = runEndBs(pos);
      return bsEnd < len && clean.charCodeAt(bsEnd) === 0x22;
    }
    return false;
  };

  const startsCredentialAt = (pos: number): boolean => {
    if (pos >= len) return false;
    if (isTokenStart(pos)) {
      const km = parseKeyAt(pos, false);
      if (km !== null && km.spanStart <= pos && hasValue(km)) return true;
    }
    if (isBearerStart(pos) && bearerHasToken(pos) && markerEndAt(runEndWs(pos + 6)) === -1) {
      return true;
    }
    return false;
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
    if (end === -1) return -1;
    if (end - pos === REDACTED_VALUE.length && isBareContRedacted(pos)) return -1;
    return end;
  };

  // Single iterative hasValue loop merging keyHasValue and resolveStructuralVerdict (M-1, M-17).
  const stepHasValue = (key: KeyMatch): boolean | KeyMatch => {
    const block = keyBlock(key, lf);
    if (block !== null || hardBlock(key) !== null) return true;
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
      if (key.kind !== KEY_KIND_HEADER && (key.sep === "=" || key.sep === "==")) {
        const isEqRunDelim = (c: number): boolean =>
          c === 0x2c || c === 0x3b || c === 0x5d || c === 0x7d;
        if (!isEqRunDelim(ch)) return true;
        const ctx = getEqContext();
        const qClose = ctx.quoteClose[p] ?? -1;
        if (qClose !== -1) {
          let q = p;
          while (q < qClose && isEqRunDelim(clean.charCodeAt(q))) q += 1;
          return q < qClose && !isSpace(clean.charCodeAt(q));
        }
        if (ch === 0x5d || ch === 0x7d) {
          const next = p + 1;
          const cClose = ctx.containerClose[key.spanStart] ?? 0;
          if (cClose !== 0 && ch === cClose) {
            if (next >= len || isSpace(clean.charCodeAt(next)) || isEqRunDelim(clean.charCodeAt(next))) {
              return false;
            }
          } else if (cClose === 0 && (next >= len || isSpace(clean.charCodeAt(next)))) {
            return false;
          }
        } else {
          const next = p + 1;
          if (next >= len || isSpace(clean.charCodeAt(next))) return false;
          const afterDelim = parseKeyAt(next, true);
          if (
            afterDelim !== null &&
            afterDelim.kind === KEY_KIND_NONE &&
            (afterDelim.sep === "=" || afterDelim.sep === ":")
          ) {
            return false;
          }
        }
        let q = p;
        while (q < len && isEqRunDelim(clean.charCodeAt(q))) q += 1;
        return q < len && !isSpace(clean.charCodeAt(q));
      }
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
    const step0 = stepHasValue(key);
    if (typeof step0 === "boolean") {
      hasValueCache[key.spanStart] = step0 ? 1 : 0;
      return step0;
    }
    const visited: number[] = [key.spanStart];
    let cur: KeyMatch = step0;
    let verdict: boolean;
    while (true) {
      const cached = hasValueCache[cur.spanStart] ?? -1;
      if (cached !== -1) {
        verdict = cached === 1;
        break;
      }
      visited.push(cur.spanStart);
      const step = stepHasValue(cur);
      if (typeof step === "boolean") {
        verdict = step;
        break;
      }
      cur = step;
    }
    const byte = verdict ? 1 : 0;
    for (const pos of visited) hasValueCache[pos] = byte;
    return verdict;
  };
  let eqContext: { readonly quoteClose: Int32Array; readonly containerClose: Uint8Array } | null =
    null;

  // Lazy single-pass O(N) quote/container context for unquoted "=" value scanning.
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
    while (p < len) {
      const ch = clean.charCodeAt(p);
      const top = stack.length > 0 ? (stack[stack.length - 1] ?? 0) : 0;
      if (isSpace(ch)) {
        containerClose[p] = top;
        p += 1;
        continue;
      }
      if (ch === 0x5c) {
        const bsEnd = runEndBs(p);
        const openBs = bsEnd - p;
        if (bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
          const qEnd = scanDoubleQuoted(clean, bsEnd, openBs, bsMemo);
          let closeStart = len;
          if (qEnd > bsEnd + 1) {
            if (qEnd < len) {
              closeStart = qEnd - openBs - 1;
            } else if (clean.charCodeAt(len - 1) === 0x22) {
              const cand = len - 1;
              let bs = 0;
              while (cand - 1 - bs >= bsEnd + 1 && clean.charCodeAt(cand - 1 - bs) === 0x5c) {
                bs += 1;
              }
              if (bs === openBs) closeStart = cand - openBs;
            }
          }
          for (let k = bsEnd + 1; k < closeStart; k++) quoteClose[k] = closeStart;
          prevNonWs = 0x22;
          p = qEnd;
          continue;
        }
        for (let k = p; k < bsEnd; k++) containerClose[k] = top;
        prevNonWs = 0x5c;
        p = bsEnd;
        continue;
      }
      if (ch === 0x22) {
        const qEnd = scanDoubleQuoted(clean, p, 0, bsMemo);
        let closeStart = len;
        if (qEnd > p + 1) {
          if (qEnd < len) {
            closeStart = qEnd - 1;
          } else if (clean.charCodeAt(len - 1) === 0x22) {
            let bs = 0;
            while (len - 2 - bs > p && clean.charCodeAt(len - 2 - bs) === 0x5c) bs += 1;
            if ((bs & 1) === 0) closeStart = len - 1;
          }
        }
        for (let k = p + 1; k < closeStart; k++) quoteClose[k] = closeStart;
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
        const closeStart = closed ? qEnd - 1 : len;
        for (let k = p + 1; k < closeStart; k++) quoteClose[k] = closeStart;
        prevNonWs = 0x27;
        p = qEnd;
        continue;
      }
      if (ch === 0x7b || ch === 0x5b) {
        containerClose[p] = top;
        if (stack.length < MAX_CONTAINER_DEPTH) {
          stack.push(ch === 0x7b ? 0x7d : 0x5d);
        }
        prevNonWs = ch;
        p += 1;
        continue;
      }
      if (ch === 0x7d || ch === 0x5d) {
        if (top === ch) stack.pop();
        containerClose[p] = stack.length > 0 ? (stack[stack.length - 1] ?? 0) : 0;
        prevNonWs = ch;
        p += 1;
        continue;
      }
      containerClose[p] = top;
      prevNonWs = ch;
      p += 1;
    }
    eqContext = { quoteClose, containerClose };
    return eqContext;
  };

  const isKeyOrQuoteAt = (pos: number): boolean => {
    if (pos >= len) return false;
    if (hasQuoteAt(pos)) return true;
    const km = parseKeyAt(pos, true);
    return km !== null && (km.sep === "=" || km.sep === ":");
  };

  const scanEqBareValue = (start: number): number => {
    const { quoteClose, containerClose } = getEqContext();
    const qClose = quoteClose[start] ?? -1;
    const cClose = qClose === -1 ? (containerClose[start] ?? 0) : 0;
    let p = start;
    if (isBareContRedacted(p)) p += REDACTED_VALUE.length;
    while (p < len) {
      const ch = clean.charCodeAt(p);
      if (isSpace(ch)) break;
      if (qClose !== -1 && p >= qClose) {
        const next = runEndBs(p) + 1;
        if (next >= len || isBareStop(clean.charCodeAt(next))) break;
        return scanBareValue(p);
      }
      if (cClose !== 0) {
        if ((ch === 0x2c || ch === 0x3b) && isKeyOrQuoteAt(p + 1)) break;
        if (ch === cClose) {
          const next = p + 1;
          const nc = next < len ? clean.charCodeAt(next) : 0;
          if (
            next >= len ||
            isSpace(nc) ||
            nc === 0x2c ||
            nc === 0x3b ||
            nc === 0x7d ||
            nc === 0x5d
          ) {
            break;
          }
        }
      }
      if (p > start && startsCredentialAt(p)) break;
      p += 1;
    }
    if (p >= len || isSpace(clean.charCodeAt(p)) || (qClose !== -1 && p >= qClose)) {
      while (p > start) {
        const pc = clean.charCodeAt(p - 1);
        if (pc !== 0x2c && pc !== 0x3b && pc !== 0x7d && pc !== 0x5d) break;
        p -= 1;
      }
    }
    return p;
  };

  const scanBareValue = (start: number): number => {
    let p = start;
    if (isBareContRedacted(p)) p += REDACTED_VALUE.length;
    while (p < len) {
      const ch = clean.charCodeAt(p);
      if (isBareStop(ch)) break;
      if (p > start && startsCredentialAt(p)) break;
      p += 1;
    }
    return p;
  };

  // Rule 1 quoted-key probe reusing parseKeyAt (M-2).
  const shouldDeclineQuotedString = (
    quoteStart: number,
    crossedNewline: boolean,
    outerSep: string,
  ): boolean => {
    const inner = parseKeyAt(quoteStart, true);
    if (inner === null) return false;
    if (inner.kind !== KEY_KIND_NONE && hasValue(inner)) return true;
    return crossedNewline && inner.isEntryKey && inner.sep === outerSep;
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

  // Ordered value-start dispatch 1..7 (M-5, M-9, M-10, M-11, M-15).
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
      if (key.kind !== KEY_KIND_STRUCTURAL && info !== null && info.lastTag !== -1) {
        return finish(info.lastTag, false, info.lastTag, false);
      }
      const hb = hardBlock(key);
      if (hb !== null) {
        const end = blockEnd(hb);
        return { end, closed: true, header, walk: key.sepEnd, isQuotedOrContainer: false };
      }
      return null;
    };

    while (true) {
      const info = key.sep === ":" ? yamlSuffix(lf, key) : null;
      const block = keyBlock(key, lf);

      // Without an LF block, an indicator alone is the value.
      if (info !== null && info.kind === "indicator" && block === null) {
        const indEnd = scanBareValue(info.pos);
        return finish(indEnd, false, indEnd, false);
      }

      // Without an LF block, a tag alone is the value.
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

      // Skip leading YAML !tag / &anchor prefixes after a newline (matches yamlSuffix).
      if (key.sep === ":" && vs.crossed && (ch === 0x21 || ch === 0x26)) {
        const lineEnd = lf.end[lf.id[p] ?? 0] ?? len;
        const chain = skipTags(lf, p, lineEnd);
        if (chain.lastTag !== -1) {
          p = chain.pos >= lineEnd || isBareStop(clean.charCodeAt(chain.pos)) ? chain.lastStart : chain.pos;
          ch = clean.charCodeAt(p);
        }
      }

      // Rule 1: Quoted string (B-2).
      if (ch === 0x22 || ch === 0x27 || ch === 0x5c) {
        let quotePos = -1;
        let quoteChar = 0;
        let openBs = 0;
        if (ch === 0x5c) {
          const bsEnd = runEndBs(p);
          if (bsEnd < len && clean.charCodeAt(bsEnd) === 0x22) {
            quotePos = bsEnd;
            quoteChar = 0x22;
            openBs = bsEnd - p;
          }
        } else {
          quotePos = p;
          quoteChar = ch;
        }

        if (quotePos !== -1) {
          const qEnd = quoteEndAt(p, quotePos, quoteChar, openBs);
          if (key.sep === ":" && clean.charCodeAt(runEndHorizWs(qEnd)) === 0x3a) {
            for (const b of [block, hardBlock(key)]) {
              if (b === null) continue;
              const pl = b.t.id[p] ?? 0;
              if (
                pl <= (b.t.id[key.sepStart] ?? 0) ||
                !isYamlPos(b.t, p, pl) ||
                (b.t.indent[pl] ?? 0) <= b.col
              ) {
                continue;
              }
              const end = blockEnd(b);
              if (end >= qEnd) {
                // Resume at a one-line quoted key, or on the line where the quote closes, backing up over
                // an identifier split by a HARD break. Nested quoted keys are not rescanned (N-8, P-2).
                let walk = p;
                if (parseKeyAt(p, true) === null) {
                  walk = hard.start[hard.id[qEnd - 1] ?? 0] ?? 0;
                  while (walk > p && isIdentChar(clean.charCodeAt(walk - 1))) walk -= 1;
                }
                return { end, closed: true, header, walk, isQuotedOrContainer: false };
              }
            }
          }

          if (!shouldDeclineQuotedString(p, vs.crossed, key.sep)) {
            const completed =
              qEnd < len ||
              (qEnd === len && len > quotePos + 1 && clean.charCodeAt(len - 1) === quoteChar);
            return finish(qEnd, true, qEnd, completed);
          }
        }
      }

      // Rule 2: Balanced container '{' or '[' (B-9).
      if (ch === 0x7b || ch === 0x5b) {
        const cRes = scanContainer(clean, p, bsMemo);
        if (
          cRes.completed &&
          cRes.end < len &&
          !isBareStop(clean.charCodeAt(cRes.end)) &&
          !(getBoundary(boundaries, cRes.end) !== 0 && startsCredentialAt(cRes.end))
        ) {
          const bareEnd = scanBareValue(cRes.end);
          return finish(bareEnd, false, bareEnd, false);
        }
        return finish(cRes.end, cRes.completed, cRes.end, cRes.completed);
      }

      // Rule 3: LF YAML block child (A-7 / B-5 / B-6).
      if (block !== null) {
        const end = blockEnd(block);
        return { end, closed: true, header, walk: key.sepEnd, isQuotedOrContainer: false };
      }

      // Rule 4: Crossed newline and next non-blank, non-comment line is a non-secret sibling.
      if (vs.next !== -1 && rule4(vs.next, key) === true) {
        return fallback(info);
      }

      // Rule 5: Another secret or header key that has a value -> chain (B-3, B-8).
      const nextKey = parseKeyAt(p, false);
      if (nextKey !== null && hasValue(nextKey)) {
        if (nextKey.kind === KEY_KIND_HEADER) header = nextKey;
        key = nextKey;
        continue;
      }

      // Rule 6: Bearer + whitespace/boundary + token (or credential key with value -> chain).
      if (isBearerStart(p) && hasBearerSep(p)) {
        let bPos = p;
        let prevCur = -1;
        let lastByBoundary = false;
        let chainedCred: KeyMatch | null = null;
        while (true) {
          const afterBearer = runEndWs(bPos + 6);
          if (afterBearer >= len) break;
          if (hasBearerSep(afterBearer)) {
            const after = afterBearer + 6;
            prevCur = bPos;
            lastByBoundary = after < len && !isSpace(clean.charCodeAt(after));
            bPos = afterBearer;
            continue;
          }
          const innerCred = parseKeyAt(afterBearer, false);
          if (innerCred !== null && hasValue(innerCred)) {
            chainedCred = innerCred;
            break;
          }
          const markerEnd = markerEndAt(afterBearer);
          if (markerEnd !== -1) {
            return finish(markerEnd, false, markerEnd, false);
          }
          if (!isBareStop(clean.charCodeAt(afterBearer))) {
            const tokEnd = scanBareValue(afterBearer);
            return finish(tokEnd, false, tokEnd, false);
          }
          break;
        }
        if (chainedCred !== null) {
          if (chainedCred.kind === KEY_KIND_HEADER) header = chainedCred;
          key = chainedCred;
          continue;
        }
        if (prevCur !== -1 && lastByBoundary) {
          const tokEnd = scanBareValue(bPos);
          return finish(tokEnd, false, tokEnd, false);
        }
      }

      // For HTTP auth headers, leading ',' or ';' begins header value text.
      if (key.kind === KEY_KIND_HEADER && (ch === 0x2c || ch === 0x3b)) {
        return finish(p + 1, false, p + 1, false);
      }

      if (key.kind !== KEY_KIND_HEADER && (key.sep === "=" || key.sep === "==")) {
        if (isSpace(ch)) return fallback(info);
        const eqEnd = scanEqBareValue(p);
        if (eqEnd > p) return finish(eqEnd, false, eqEnd, false);
        return fallback(info);
      }

      // Stop if at a bare delimiter with no value (e.g. "token=, ").
      if (isBareStop(ch)) return fallback(info);

      // Rule 7: Bare scalar.
      const bareEnd = scanBareValue(p);
      if (bareEnd > p) return finish(bareEnd, false, bareEnd, false);
      return fallback(info);
    }
  };

  // HTTP Auth Header Field vs Header line (B-1).
  const isHeaderField = (key: KeyMatch, valRes: ValueResult): boolean => {
    if (!valRes.isQuotedOrContainer || !valRes.closed) return false;
    const afterVal = runEndHorizWs(valRes.end);
    const validAfter =
      afterVal >= len ||
      clean.charCodeAt(afterVal) === 0x2c ||
      clean.charCodeAt(afterVal) === 0x7d ||
      clean.charCodeAt(afterVal) === 0x5d ||
      clean.charCodeAt(afterVal) === 0x0a;
    if (!validAfter) return false;
    if (key.hasClosingQuote) return true;
    const lineStart = lf.start[lf.id[key.spanStart] ?? 0] ?? 0;
    let prev = key.spanStart - 1;
    while (prev >= lineStart && isHorizWs(clean.charCodeAt(prev))) prev -= 1;
    if (prev < lineStart) return false;
    const pc = clean.charCodeAt(prev);
    return pc === 0x7b || pc === 0x2c || pc === 0x5b;
  };

  const headerLineOf = (key: KeyMatch, res: ValueResult): KeyMatch | null => {
    const h = res.header ?? (key.kind === KEY_KIND_HEADER ? key : null);
    if (h === null || isHeaderField(h, res)) return null;
    return h;
  };

  // Flat iterative walk replacing dangling-key mini-parser and scanHeaderLineEnd (M-6).
  const redactionEnd = (key: KeyMatch): number => {
    const res = hasValue(key) ? scanValue(key) : null;
    if (res === null) return -1;
    let end = res.end;
    let q = res.walk;
    let header = headerLineOf(key, res);
    if (header !== null) end = realLineEnd[Math.max(0, end - 1)] ?? len;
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
          header !== null || h !== null
            ? (realLineEnd[Math.max(0, r.end - 1)] ?? len)
            : r.end;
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

  // Pass 0: independent linear URL-userinfo span collection (never skips Pass 1 recognizers).
  const urlSpans: RedactionSpan[] = [];
  let u = clean.indexOf("://");
  while (u !== -1) {
    const auth = parseUrlAuthorityAt(clean, u);
    if (auth !== null && auth.redactEnd !== -1) {
      urlSpans.push({ start: auth.authStart, end: auth.redactEnd, text: REDACTED_SECRET_MARKER });
      u = clean.indexOf("://", auth.redactEnd);
    } else {
      u = clean.indexOf("://", u + 3);
    }
  }

  // Pass 1: credential/key/Bearer/JWT scan over the untouched normalized input.
  const credSpans: RedactionSpan[] = [];
  let i = 0;

  while (i < len) {
    const tokStartOk = isTokenStart(i);
    if (!tokStartOk && !(isBearerStart(i) && hasBearerSep(i))) {
      i += 1;
      continue;
    }

    // 1. Auth header or secret key assignment.
    if (tokStartOk) {
      const km = parseKeyAt(i, false);
      if (km !== null && km.spanStart <= (nextCredential[i] ?? len)) {
        const end = redactionEnd(km);
        if (end !== -1) {
          const marker =
            km.kind === KEY_KIND_HEADER ? REDACTED_HEADER_MARKER : REDACTED_SECRET_MARKER;
          credSpans.push({ start: km.spanStart, end, text: marker });
          i = Math.max(i + 1, end);
          continue;
        }
      }
    }

    // 2. Standalone Bearer credential (A-10, B-8, M-8, M-15).
    if (isBearerStart(i) && hasBearerSep(i)) {
      let cur = i;
      let tokStart = runEndWs(i + 6);
      let prevCur = -1;
      let lastByBoundary = false;
      // Collapse consecutive Bearer introducers into one.
      while (tokStart < len && hasBearerSep(tokStart)) {
        const after = tokStart + 6;
        prevCur = cur;
        lastByBoundary = after < len && !isSpace(clean.charCodeAt(after));
        cur = tokStart;
        tokStart = runEndWs(after);
      }

      if (tokStart < len && !isBareStop(clean.charCodeAt(tokStart))) {
        const markerEnd = markerEndAt(tokStart);
        if (markerEnd !== -1) {
          credSpans.push({
            start: i,
            end: markerEnd,
            text: `Bearer ${clean.slice(tokStart, markerEnd)}`,
          });
          i = markerEnd;
          continue;
        }
        if (startsCredentialAt(tokStart)) {
          credSpans.push({ start: i, end: tokStart, text: "Bearer " });
          i = tokStart;
          continue;
        }
        const tokEnd = scanBareValue(tokStart);
        credSpans.push({ start: i, end: tokEnd, text: `Bearer ${REDACTED_VALUE}` });
        i = tokEnd;
        continue;
      }

      // If the last collapsed introducer was recognized only by a boundary bit and nothing
      // valid follows it (EOF or bare stop), treat it as the token (M-15).
      if (prevCur !== -1 && lastByBoundary) {
        const tokEnd = scanBareValue(cur);
        credSpans.push({ start: i, end: tokEnd, text: `Bearer ${REDACTED_VALUE}` });
        i = tokEnd;
        continue;
      }

      // Bearer introducer(s) with nothing after them stay literal.
      i = cur + 6;
      continue;
    }

    // 3. Standalone JWT (A-5, B-8).
    if (tokStartOk) {
      const jwt = probeJwtAt(i);
      if (jwt !== null) {
        const seg3Start = jwt.seg2End + 1;
        let end = jwt.seg3End;
        // Only main JWT scanner trims segment 3 at boundary + credential.
        for (let p = seg3Start; p < jwt.seg3End; p++) {
          if (
            p > seg3Start &&
            getBoundary(boundaries, p) !== 0 &&
            (startsCredentialAt(p) || probeJwtAt(p) !== null)
          ) {
            end = p;
            break;
          }
        }
        credSpans.push({ start: i, end, text: REDACTED_JWT_MARKER });
        i = end;
        continue;
      }
    }

    i += 1;
  }

  if (urlSpans.length === 0 && credSpans.length === 0) return clean;

  // Pass 2: linear union of sorted urlSpans and credSpans.
  const out: string[] = [];
  let outCursor = 0;
  let ui = 0;
  let ci = 0;
  let curStart = -1;
  let curEnd = -1;
  let curText = "";

  while (ui < urlSpans.length || ci < credSpans.length) {
    const us = ui < urlSpans.length ? urlSpans[ui] : undefined;
    const cs = ci < credSpans.length ? credSpans[ci] : undefined;
    let next: RedactionSpan;
    if (us !== undefined && (cs === undefined || us.start < cs.start)) {
      next = us;
      ui += 1;
    } else if (cs !== undefined) {
      next = cs;
      ci += 1;
    } else {
      break;
    }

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
  if (outCursor < len) out.push(clean.slice(outCursor));
  const merged = out.join("");
  if (credSpans.length === 0 || !merged.includes("://")) return merged;

  // Final linear URL-span pass guarantees idempotency if Pass 1 removed a quote/space before a trailing '@'.
  const finalOut: string[] = [];
  let finalCursor = 0;
  let fu = merged.indexOf("://");
  while (fu !== -1) {
    const auth = parseUrlAuthorityAt(merged, fu);
    if (auth !== null && auth.redactEnd !== -1) {
      if (auth.authStart > finalCursor) finalOut.push(merged.slice(finalCursor, auth.authStart));
      finalOut.push(REDACTED_SECRET_MARKER);
      finalCursor = auth.redactEnd;
      fu = merged.indexOf("://", auth.redactEnd);
    } else {
      fu = merged.indexOf("://", fu + 3);
    }
  }
  if (finalCursor === 0) return merged;
  if (finalCursor < merged.length) finalOut.push(merged.slice(finalCursor));
  return finalOut.join("");
}

export function scrubSecretStrings(raw: string): string {
  const normalized = normalizeWithBoundaries(raw, true);
  const pemScrubbed = scrubPemBlocksWithBoundaries(normalized.clean, normalized.boundaries);
  return scanStructuredSecrets(pemScrubbed.clean, pemScrubbed.boundaries);
}

// Stage 4: Key normalization & prototype-safe object-tree redaction.

export function canonicalizeSecurityKey(key: string): string {
  return sanitizeForDisplay(key).toLowerCase().replace(/[_-]/g, "");
}

function classifyObjectKey(rawKey: string): {
  readonly isHeader: boolean;
  readonly isScalar: boolean;
  readonly isStructural: boolean;
  readonly inLegacySet: boolean;
} {
  const norm = normalizeWithBoundaries(rawKey, true);
  const clean = norm.clean;
  const len = clean.length;
  const canon = clean.toLowerCase().replace(/[_-]/g, "");
  const inLegacySet = Object.hasOwn(REDACTED_SECRET_KEYS, canon);

  // Find trailing identifier run in rawKey (matching A-8 text header rule before flattening separators).
  let end = len;
  while (end > 0 && !isIdentChar(clean.charCodeAt(end - 1))) end -= 1;
  let start = end;
  while (start > 0 && isIdentChar(clean.charCodeAt(start - 1))) start -= 1;

  if (start === end) {
    return { isHeader: false, isScalar: false, isStructural: false, inLegacySet };
  }
  const cls = classifyIdentRun(clean, norm.boundaries, start, end);
  return {
    isHeader: cls.kind === KEY_KIND_HEADER,
    isScalar: cls.kind === KEY_KIND_SCALAR,
    isStructural: cls.kind === KEY_KIND_STRUCTURAL,
    inLegacySet,
  };
}

function defaultIsSecretObjectKey(key: string): boolean {
  const info = classifyObjectKey(key);
  return info.inLegacySet || info.isHeader || info.isScalar || info.isStructural;
}

function isStructuralOnlyObjectKey(key: string): boolean {
  const info = classifyObjectKey(key);
  return info.isStructural && !info.inLegacySet && !info.isHeader && !info.isScalar;
}

export function isSecretLikeKey(key: string): boolean {
  const normalized = sanitizeForDisplay(key).toLowerCase().replace(/[^a-z0-9]/g, "");
  return Object.hasOwn(FORBIDDEN_CONFIG_SECRET_KEYS, normalized) || SECRET_LIKE_KEY_RE.test(normalized);
}

export function isRedactedOutputKey(key: string): boolean {
  return defaultIsSecretObjectKey(key) || isSecretLikeKey(key);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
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
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, depth + 1, maxDepth, isSecretKey));
  }
  if (!isPlainObject(value)) return value;

  const rawEntries = Object.entries(value);
  const displayedKeys: string[] = new Array(rawEntries.length);
  const reserved = new Set<string>();

  // Pass 1: derive displayed keys via scrubSecretStrings and reserve unchanged names.
  for (let i = 0; i < rawEntries.length; i++) {
    const entry = rawEntries[i];
    if (entry === undefined) continue;
    const rawKey = entry[0];
    const displayed = scrubSecretStrings(rawKey);
    displayedKeys[i] = displayed;
    if (displayed === rawKey) {
      reserved.add(rawKey);
    }
  }

  // Pass 2: assign entries using per-base collision cursors (O(1) amortized per key).
  const outMap = new Map<string, unknown>();
  const cursors = new Map<string, number>();

  for (let i = 0; i < rawEntries.length; i++) {
    const entry = rawEntries[i];
    if (entry === undefined) continue;
    const rawKey = entry[0];
    const entryVal = entry[1];
    const base = displayedKeys[i] ?? rawKey;

    let finalKey: string;
    if (base === rawKey) {
      finalKey = rawKey;
    } else if (!reserved.has(base) && !outMap.has(base)) {
      finalKey = base;
    } else {
      let n = cursors.get(base) ?? 2;
      while (reserved.has(`${base}#${n}`) || outMap.has(`${base}#${n}`)) {
        n += 1;
      }
      finalKey = `${base}#${n}`;
      cursors.set(base, n + 1);
    }

    const isNumOrBool = typeof entryVal === "number" || typeof entryVal === "boolean";
    const redactByKey =
      isSecretKey(rawKey) && !(isNumOrBool && isStructuralOnlyObjectKey(rawKey));

    outMap.set(
      finalKey,
      redactByKey ? REDACTED_VALUE : redactValue(entryVal, depth + 1, maxDepth, isSecretKey),
    );
  }

  return Object.fromEntries(outMap);
}

// Prototype-safe recursive redaction matching snake/kebab/camel secret keys and scrubbing secret string leaves.
export function redactCosmosSecretObject(
  value: unknown,
  maxDepth = MAX_REDACT_DEPTH,
  isSecretKey: (key: string) => boolean = defaultIsSecretObjectKey,
): unknown {
  return redactValue(value, 0, maxDepth, isSecretKey);
}

// Recursively scrubs secret string leaves and displayed keys without redacting values by key name.
export function redactSecretLeaves<T>(value: T): T {
  return redactValue(value, 0, MAX_REDACT_DEPTH, () => false) as T;
}

// Removes literal tokens, auth headers, JSON/escaped-JSON/bare secret fields, ANSI/control chars, and caps total length.
export function sanitizeErrorSnippet(raw: string, accessToken?: string): string {
  const firstPass = accessToken ? raw.replaceAll(accessToken, REDACTED_VALUE) : raw;
  const normalized = normalizeWithBoundaries(firstPass, true);
  const secondPass = accessToken
    ? replaceLiteralWithBoundaries(normalized.clean, normalized.boundaries, accessToken, REDACTED_VALUE)
    : normalized;
  const pemScrubbed = scrubPemBlocksWithBoundaries(secondPass.clean, secondPass.boundaries);
  const scrubbed = scanStructuredSecrets(pemScrubbed.clean, pemScrubbed.boundaries)
    .replace(/\s+/g, " ")
    .trim();
  if (scrubbed.length <= MAX_ERROR_SNIPPET_CHARS) return scrubbed;
  return `${scrubbed.slice(0, MAX_ERROR_SNIPPET_CHARS - 3)}...`;
}

export function sanitizeCosmosErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const cleaned = sanitizeErrorSnippet(raw);
  return cleaned.length > 0 ? cleaned : "Unknown Cosmos error.";
}
