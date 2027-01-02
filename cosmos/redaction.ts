/**
 * @module cosmos/redaction
 * Zero-import linear-time secret scrubber for Cosmos output, logs, and errors.
 * normalize -> PEM / URL / JWT / key formats -> labelled values -> Bearer -> object/error helpers.
 * The end of a labelled value is never guessed: it is a complete quoted string or bracket pair,
 * otherwise the whole line plus every deeper-indented line below it.
 */

export const MAX_REDACT_DEPTH = 32;
export const MAX_ERROR_SNIPPET_CHARS = 300;
export const REDACTED_VALUE = "[REDACTED]";
const MARKER_SOURCE =
  "\\[(?:REDACTED(?:_(?:HEADER|SECRET|JWT|NON_PLAIN_OBJECT))?|TRUNCATED_DEPTH)\\]";
export const REDACTION_MARKER_RE = new RegExp(MARKER_SOURCE);
export const CONTROL_CHAR_RE = /\p{Cc}/u;
export const SINGLE_LINE_DISALLOWED_RE =
  /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/u;

const REDACTED_SECRET = "[REDACTED_SECRET]";
const REDACTED_HEADER = "[REDACTED_HEADER]";
const REDACTED_JWT = "[REDACTED_JWT]";
const MARKER_GLOBAL_RE = new RegExp(MARKER_SOURCE, "g");
// A marker from an earlier scrub that is the complete value, possibly quoted or last in a quoted string.
const MARKER_VALUE_RE = new RegExp(
  `(\\\\*["'\`]|)${MARKER_SOURCE}\\1(?=\\\\*["'\`]?[ \\t]*(?:[\\n,;)}\\]]|$))`,
  "y",
);
const BOOL_PREFIX_RE =
  /^(?:has|is|requires?|needs|allows?|enabled?|disabled?|supports|uses?)(?:[_-]|[A-Z])/;
// Terminal escapes: OSC (closed by BEL/ST), CSI, charset selection, then any bare introducer.
const ESC = "\x1b";
const ESCAPE_SEQUENCE_RE = new RegExp(
  `(?:${ESC}\\]|\x9d)[^\x07\x9c\x9d${ESC}]*(?:[\x07\x9c]|${ESC}\\\\)` +
    `|(?:${ESC}\\[|\x9b)[\\x20-\\x3f]*[\\x40-\\x7e]|${ESC}[(-+][^]|${ESC}[@-_]`,
  "g",
);
const CTRL_RE = /[^\P{Cc}\n\t]/gu;
const FORMAT_RE = /[\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/gu;
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

const EMOJI_VS_RE = /\p{Extended_Pictographic}/u;
const EMOJI_ZWJ_RE = /[\p{Extended_Pictographic}\p{Emoji_Modifier}]/u;
const JOINING_SCRIPT_RE =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Thaana}\p{Script=Nko}\p{Script=Mandaic}\p{Script=Mongolian}]/u;

const SECRET_KEY_NAMES =
  "authorization xapikey cookies cookie secret token password apikey routingkey webhookid certificatepem jwksjson signingsecret webhooksecret bearertoken accesstoken refreshtoken clientsecret installtoken";
export const REDACTED_SECRET_KEYS: Readonly<Record<string, true>> = Object.freeze(
  Object.fromEntries(SECRET_KEY_NAMES.split(" ").map((word) => [word, true as const])),
);
const FORBIDDEN_KEY_RE = /^(?:authheader|pat|envvarupserts|environmentvariables|envvars)$/;
const STRUCTURAL_KEY_RE =
  /(?:tokens|secrets|passwords|credentials|jwks|apikeys|privatekeys|secretkeys|accesskeys|signingkeys|encryptionkeys|routingkeys)\d{0,4}$/;
const SECRET_LIKE_RE =
  /authorization|cookie|secret|token|password|passwd|passphrase|credential|apikey|privatekey|routingkey|certificatepem|jwks|oauth|bearer|signing|webhookurl/;
const SCALAR_SECRET_RE = /(?:accesskey|encryptionkey|webhookid)\d{0,4}$/;

// A key may follow any non-key character, a JSON escape such as \n, or a percent escape such as %0a.
const KEY_START = "(?:(?<![A-Za-z0-9_-])|(?<=\\\\(?:[nrtbf]|u[0-9A-Fa-f]{4})|%[0-9A-Fa-f]{2}))";
const KEY_FORMATS =
  "gh[oprsu]_[A-Za-z0-9]{36}" +
  "|github_pat_[A-Za-z0-9_]{82}" +
  "|gl(?:pat|rt|dt|ft|ffct|soat|imt|oas|agent|cbt|ptt)-[A-Za-z0-9_.-]{20}[A-Za-z0-9_.-]*" +
  "|GR1348941[A-Za-z0-9_-]{20}[A-Za-z0-9_-]*" +
  "|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40}[A-Za-z0-9_-]*" +
  "|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}" +
  "|sk-ant-(?:api03|admin01|oat01)-[A-Za-z0-9_-]{80}[A-Za-z0-9_-]*" +
  "|(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z2-7]{16}" +
  "|AIza[A-Za-z0-9_-]{35}" +
  "|GOCSPX-[A-Za-z0-9_-]{28}[A-Za-z0-9_-]*" +
  "|xox(?:e\\.xox[bp]|[bpoaser])-[0-9A-Za-z-]{8}[0-9A-Za-z-]*" +
  "|xapp-\\d-[A-Za-z0-9]+-\\d+-[a-z0-9]+" +
  "|[sr]k_(?:live|test|prod)_[A-Za-z0-9]{10}[A-Za-z0-9]*" +
  "|npm_[A-Za-z0-9]{36}" +
  "|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50}[A-Za-z0-9_-]*" +
  "|hf_[A-Za-z]{34}" +
  "|SG\\.[A-Za-z0-9=_.-]{66}" +
  "|sbp_[a-f0-9]{40}" +
  "|do[opr]_v1_[a-f0-9]{64}" +
  "|AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}" +
  "|dk[sm]_[0-9a-f]{64}" +
  "|dkg_[0-9a-f]{12}_[A-Za-z0-9_-]{43}" +
  "|dkr_(?:[0-9a-f]{64}|[0-9a-f-]{16,36}_[0-9a-f]{64}_[0-9a-f]{64})";
const KEY_FORMAT_RE = new RegExp(`${KEY_START}(?:${KEY_FORMATS})(?![A-Za-z0-9_-])`, "g");
const JWT_RE = new RegExp(
  `${KEY_START}eyJ[A-Za-z0-9_-]{8}[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]+){1,3}`,
  "g",
);
const JWT_TAIL_RE = new RegExp(
  `${KEY_START}eyJ[A-Za-z0-9_-]{5}[A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]*){0,2}$`,
);
const PEM_RE = /-----BEGIN ([^\n-]{1,60})[^]*?(?:-----END \1-----|$)/gi;
const URL_USERINFO_RE = /(?<=:(?:\/|\\\/){2})(?!git@(?![^\s/"`<>]*@))[^\s/"`<>]*@/gi;
const URL_TAIL_RE = /(?<=:(?:\/|\\\/){2})(?!git@)[^\s/"`<>]+$/i;

// Labels: any quoted key (classified in full) or a bare name ending in a secret word.
const SECRET_WORDS =
  "(?<!\\[REDACTED_)(?:x[-_])?(?:authorization|cookies?|secrets?|(?:(?:auth|access)[_-])?tokens?|passwords?|passwd|passphrase|credentials?" +
  "|(?:api|private|secret|access|signing|encryption|routing)[_ -]?keys?|secret[_-]?key[_-]?base" +
  "|webhook[_-]?id|certificate[_-]?pem|jwks(?:[_-]?json)?)(?:[_-]?\\d{1,4})?" +
  "|(?<![A-Za-z0-9_-])value";
const LABEL_RE = new RegExp(
  `(?:(["'])([^"'\\\\\\n]{1,256}|(?:(?!\\\\{0,9}\\1)[^\\n:=]){1,256})(\\\\*\\1)|(${SECRET_WORDS})([\\\\"'\`*\\]]*))\\s*` +
    `(?:(?::(?!:|//)|=(?![ \\t]*\\n\\w+=[^=\\s]))[=>]*|%3[AD])\\s*`,
  "gi",
);
const HEADER_KEY_RE = /(?:authorization|cookies?|^x[-_](?:api[-_]key|(?:auth|access)[-_]token))$/i;
const SIBLING_NAME_RE = /\b(?:name|key)\\*["']?\s*[:=]\s*/gi;
const BARE_NAME_RE = /[^,;}\]\n]*/y;
const LITERAL_VALUE_RE =
  /(?:(?:true|false|null|undefined|none)(?=[\s,;)}\]]|$)|string(?=[\n,;)}\]]|$))/iy;
const JSON_NUMBER_RE = /-?\d[\d.eE+-]*(?=\s*(?:[,}\]]|$))/y;
const NUMBER_VALUE_RE = /-?\d[\d.,]*(?=[\s,;)}\]]|$)/y;
// Greedy, so it finds the last quote or bracket that a line opens right after ":" or "=".
const LAST_OPENER_RE = /.*[:=][ \t]*(?=\\*["'`]|[{[])/y;
const INLINE_END_RE = /[ \t]*(?:[,;)}\]]|$)/y;
const BLANK_RE = /\s*/y;
// YAML list dashes, diff "+" and quote ">" count as indentation.
const INDENT_RE = /[ \t+>]*(?:- )?[ \t+>]*/y;
const OPEN_QUOTE_RE = /\\*["'`]/y;
const OPENER_RE = /\\*["'`]|\{|\[(?!REDACTED)/y;
const TOKENS_VALUE_RE = /\\*["'`]|[{[|>\uFDD0\uFDD1]/y;
const BEARER_RE = /(bearer(?:\s|:|%20|bearer|[^\w\s:]bearer)+(?:\\*["'`]|))[^\s"'`]+(?<![,;\\])/gi;
// Stand-ins for the markers of this run (never valid text), so no value rule can mistake one for a value.
const SECRET_HOLD = "\uFDD0";
const JWT_HOLD = "\uFDD1";
// Real nesting doubles its backslashes per level, so deeper escapes are crafted and hidden unread.
const MAX_JSON_STRING_DEPTH = 8;
const JSON_STRING_START_RE = /(?<![^\s:,=([{])"/g;
const JSON_ESCAPE_RE = /\\(?:u([0-9a-f]{4})|([^]))/gi;
const JSON_CONTROL_ESCAPES: Readonly<Record<string, string>> = {
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};
// "\0" marks where normalize() removed something.
const SPLIT_BEARER_RE = /b\0*e\0*a\0*r\0*e\0*r\0+/gi;
const SPLIT_KEY_REST_RE = /([\uFDD0\uFDD1])\0[\w.\0-]*(?![\w.\0-]|["'\s]*[:=])/g;

/** Surrogate-safe UTF-16 prefix truncation; avoids splitting a trailing high surrogate. */
export function sliceSafeUtf16(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  if (text.length <= maxChars) return text;
  const last = text.charCodeAt(maxChars - 1);
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? maxChars - 1 : maxChars);
}

/** Rejects disallowed single-line chars while allowing ZWNJ/ZWJ/VS16 in valid joining/emoji pairs. */
export function hasDisallowedDisplayNameChars(value: string): boolean {
  if (!SINGLE_LINE_DISALLOWED_RE.test(value)) return false;
  let prev = -1;
  let prevWasVs16 = false;
  for (let i = 0; i < value.length;) {
    const cp = value.codePointAt(i) ?? -1;
    const width = cp > 0xffff ? 2 : 1;
    if (cp !== -1 && !SINGLE_LINE_DISALLOWED_RE.test(value.slice(i, i + width))) {
      prev = cp;
      prevWasVs16 = false;
      i += width;
      continue;
    }
    if ((cp !== 0x200c && cp !== 0x200d && cp !== 0xfe0f) || prev === -1) return true;
    const prevChar = String.fromCodePoint(prev);
    const next = i + width < value.length ? (value.codePointAt(i + width) ?? -1) : -1;
    const nextChar = next === -1 ? "" : String.fromCodePoint(next);
    const isKeycap = (prev >= 0x30 && prev <= 0x39) || prev === 0x23 || prev === 0x2a;
    let allowed = false;
    if (cp === 0xfe0f) {
      allowed = EMOJI_VS_RE.test(prevChar) || (isKeycap && next === 0x20e3);
    } else if (next !== -1) {
      const joiningPair = JOINING_SCRIPT_RE.test(prevChar) && JOINING_SCRIPT_RE.test(nextChar);
      const emojiZwj =
        cp === 0x200d &&
        (prevWasVs16 || prev === 0x20e3 || EMOJI_ZWJ_RE.test(prevChar)) &&
        EMOJI_VS_RE.test(nextChar);
      allowed = emojiZwj || joiningPair;
    }
    if (!allowed) return true;
    prevWasVs16 = cp === 0xfe0f;
    prev = cp;
    i += width;
  }
  return false;
}

/** Removes terminal escapes, control and (optionally) invisible characters, leaving `gap` behind. */
function normalize(raw: string, stripFormat: boolean, gap = ""): string {
  if (/^[\x20-\x7e\n\t]*$/.test(raw)) return raw;
  const text = raw.replace(ESCAPE_SEQUENCE_RE, gap).replaceAll("\r\n", "\n").replace(CTRL_RE, gap);
  return stripFormat ? text.replace(LONE_SURROGATE_RE, gap).replace(FORMAT_RE, gap) : text;
}

export const stripControlChars = (text: string): string => normalize(text, false);
export const sanitizeForDisplay = (text: string): string => normalize(text, true);
export const canonicalizeKey = (key: string): string => key.toLowerCase().replace(/[_-]/g, "");
export const canonicalizeSecurityKey = (key: string): string =>
  canonicalizeKey(normalize(key, true));

function isSecretNormalized(alpha: string): boolean {
  return FORBIDDEN_KEY_RE.test(alpha) || SECRET_LIKE_RE.test(alpha);
}

function classifyKey(rawKey: string): {
  readonly redact: boolean;
  readonly structuralOnly: boolean;
} {
  const alpha = sanitizeForDisplay(rawKey)
    .replace(MARKER_GLOBAL_RE, " ")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
  const structural = STRUCTURAL_KEY_RE.exec(alpha);
  if (structural) {
    return { redact: true, structuralOnly: !isSecretNormalized(alpha.slice(0, structural.index)) };
  }
  return {
    redact: isSecretNormalized(alpha) || SCALAR_SECRET_RE.test(alpha),
    structuralOnly: false,
  };
}

export const isSecretLikeKey = (key: string): boolean =>
  isSecretNormalized(
    sanitizeForDisplay(key)
      .toLowerCase()
      .replace(/[^a-z0-9]/g, ""),
  );
export const isRedactedOutputKey = (key: string): boolean => classifyKey(key).redact;
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function matchEnd(re: RegExp, text: string, at: number): number {
  re.lastIndex = at;
  return re.test(text) ? re.lastIndex : -1;
}

function scrubFormats(text: string, truncatedTail: boolean): string {
  const scrubbed = text
    .replace(PEM_RE, SECRET_HOLD)
    .replace(URL_USERINFO_RE, `${SECRET_HOLD}@`)
    .replace(JWT_RE, JWT_HOLD)
    .replace(KEY_FORMAT_RE, SECRET_HOLD);
  if (!truncatedTail) return scrubbed;
  return scrubbed.replace(URL_TAIL_RE, SECRET_HOLD).replace(JWT_TAIL_RE, JWT_HOLD);
}

/** `inline` means the value closed cleanly, so the rest of its line is not part of it. */
interface ValueSpan {
  readonly end: number;
  readonly inline: boolean;
}

/** End of a value opening with a quote or bracket, tracking quotes at their own escape depth. */
function structuredEnd(text: string, start: number): ValueSpan {
  let quote = "";
  let level = 0;
  let depth = 0;
  let inline = true;
  for (let i = start; i < text.length; i += 1) {
    const slashes = i;
    while (text.charAt(i) === "\\") i += 1;
    const run = i - slashes;
    const ch = text.charAt(i);
    if ("\"'`".includes(ch)) {
      if (!quote) {
        quote = ch;
        level = run;
      } else if (ch === quote && run === level) quote = "";
    } else if (ch === "\n" && quote) inline = false;
    else if (!quote && !run && "{[".includes(ch)) depth += 1;
    else if (!quote && !run && "}]".includes(ch)) depth -= 1;
    if (quote || depth > 0) continue;
    if (ch === "\n") return { end: i, inline: false };
    if (inline && matchEnd(INLINE_END_RE, text, i + 1) !== -1) return { end: i + 1, inline };
    inline = false;
  }
  return { end: text.length, inline: false };
}

/** End of the value at `start`, whose key sits on a line indented by `indent`. */
function valueEnd(text: string, start: number, indent: number, wholeLine: boolean): ValueSpan {
  const opens = matchEnd(OPENER_RE, text, start) !== -1;
  let end = start;
  if (opens && !wholeLine) {
    const value = structuredEnd(text, start);
    if (value.inline) return value;
    end = value.end;
  } else {
    const opener = matchEnd(LAST_OPENER_RE, text, start);
    if (opens || opener !== -1) end = structuredEnd(text, Math.max(start, opener)).end;
  }
  for (;;) {
    const newline = text.indexOf("\n", end);
    if (newline === -1) return { end: text.length, inline: false };
    const nextStart = text.lastIndexOf("\n", matchEnd(BLANK_RE, text, newline) - 1) + 1;
    const nextIndent = matchEnd(INDENT_RE, text, nextStart) - nextStart;
    if (nextIndent <= indent && text.charAt(newline - 1) !== "\\")
      return { end: newline, inline: false };
    end = nextStart;
  }
}

/** Whether any `name`/`key` field names a secret. The whole name is read, and nothing is read twice. */
function hasSecretSiblingName(text: string): boolean {
  SIBLING_NAME_RE.lastIndex = 0;
  while (SIBLING_NAME_RE.test(text)) {
    const start = SIBLING_NAME_RE.lastIndex;
    const end =
      matchEnd(OPEN_QUOTE_RE, text, start) === -1
        ? matchEnd(BARE_NAME_RE, text, start)
        : structuredEnd(text, start).end;
    if (classifyKey(text.slice(start, end)).redact) return true;
    SIBLING_NAME_RE.lastIndex = end;
  }
  return false;
}

function scrubLabelled(text: string, truncatedTail: boolean): string {
  const secretSibling = hasSecretSiblingName(text);
  let out = "";
  let pos = 0;
  let scanned = 0;
  let indent = matchEnd(INDENT_RE, text, 0);
  LABEL_RE.lastIndex = 0;
  for (let hit = LABEL_RE.exec(text); hit !== null; hit = LABEL_RE.exec(text)) {
    const start = LABEL_RE.lastIndex;
    const [label, , quotedKey, keyQuote = '"', bareKey = "", closers = ""] = hit;
    const key = quotedKey ?? bareKey;
    const isQuoted = quotedKey !== undefined || /["']/.test(closers);
    const isHeader = HEADER_KEY_RE.test(key);
    const wholeLine = isHeader && !isQuoted;
    const newline = text.slice(scanned, hit.index).lastIndexOf("\n");
    if (newline !== -1)
      indent = matchEnd(INDENT_RE, text, scanned + newline + 1) - (scanned + newline + 1);
    scanned = hit.index;

    const { redact, structuralOnly } = classifyKey(key);
    const isValueField = key.toLowerCase() === "value";
    if (isValueField ? !secretSibling && !(truncatedTail && isQuoted) : !redact) continue;
    if (!wholeLine && matchEnd(LITERAL_VALUE_RE, text, start) !== -1) continue;
    if (!wholeLine && matchEnd(MARKER_VALUE_RE, text, start) !== -1) continue;
    if (structuralOnly && matchEnd(NUMBER_VALUE_RE, text, start) !== -1) continue;
    // Bare `tokens = ...` is usually a count or code, so it needs a quoted, bracketed or block value.
    if (
      /^tokens/i.test(bareKey) &&
      !label.includes("\n") &&
      matchEnd(TOKENS_VALUE_RE, text, start) === -1
    )
      continue;

    // A value starting on its own line also owns the lines level with it.
    const ownIndent = label.includes("\n") ? start - text.lastIndexOf("\n", start) - 1 : 0;
    const limit = ownIndent > 0 ? Math.min(indent, ownIndent - 1) : indent;
    const numberEnd = matchEnd(JSON_NUMBER_RE, text, start);
    const { end, inline } =
      isQuoted && numberEnd !== -1
        ? { end: numberEnd, inline: true }
        : valueEnd(text, start, limit, wholeLine);
    if (end === start) continue;
    const open = text.slice(start, Math.max(start, matchEnd(OPEN_QUOTE_RE, text, start)));
    const closed = end >= start + 2 * open.length && text.endsWith(open, end);
    const quote = open ? (closed ? open : "") : inline ? keyQuote : "";
    out += `${text.slice(pos, start)}${quote}${isHeader ? REDACTED_HEADER : REDACTED_SECRET}${quote}`;
    pos = end;
    LABEL_RE.lastIndex = end;
  }
  return out + text.slice(pos);
}

/**
 * Scrubs every JSON string holding escapes in its decoded form, so an escaped tab, newline or colour
 * code acts like the real one at any nesting depth. Strings with nothing to hide stay untouched.
 */
function scrubJsonStrings(
  text: string,
  truncatedTail: boolean,
  accessToken: string,
  depth: number,
): string {
  let out = "";
  let pos = 0;
  let from = 0;
  for (;;) {
    JSON_STRING_START_RE.lastIndex = from;
    const hit = JSON_STRING_START_RE.exec(text);
    if (hit === null) return out + text.slice(pos);
    const start = hit.index + 1;
    let end = start;
    while (end < text.length && !'"\n'.includes(text.charAt(end))) {
      end += text.charAt(end) === "\\" ? 2 : 1;
    }
    from = end + 1;
    const content = text.slice(start, end);
    if (!/\\[bfnrtu]/.test(content)) continue;
    const decoded = content.replace(
      JSON_ESCAPE_RE,
      (_match, hex: string | undefined, ch: string) =>
        hex ? String.fromCharCode(Number.parseInt(hex, 16)) : (JSON_CONTROL_ESCAPES[ch] ?? ch),
    );
    const scrubbed =
      depth < MAX_JSON_STRING_DEPTH
        ? scrub(decoded, truncatedTail && end >= text.length, accessToken, depth + 1)
        : REDACTED_SECRET;
    if (scrubbed === normalize(decoded, true)) continue;
    out += text.slice(pos, start) + JSON.stringify(scrubbed).slice(1, -1);
    pos = end;
  }
}

function scrub(raw: string, truncatedTail: boolean, accessToken = "", depth = 0): string {
  const dropLiteral = (text: string): string =>
    accessToken ? text.replaceAll(accessToken, REDACTED_VALUE) : text;
  let text = normalize(
    scrubJsonStrings(dropLiteral(raw), truncatedTail, accessToken, depth),
    true,
    "\0",
  );
  if (text.includes("\0")) {
    // First pass sees removed sequences as boundaries; the second sees the text they had split.
    text = scrubFormats(text, truncatedTail)
      .replace(SPLIT_KEY_REST_RE, "$1")
      .replace(SPLIT_BEARER_RE, "Bearer ")
      .replaceAll("\0", "");
  }
  text = scrubFormats(dropLiteral(text), truncatedTail);
  return scrubLabelled(text, truncatedTail)
    .replace(BEARER_RE, `$1${REDACTED_VALUE}`)
    .replaceAll(SECRET_HOLD, REDACTED_SECRET)
    .replaceAll(JWT_HOLD, REDACTED_JWT);
}

/** Scrubs secrets from free-form text in linear time; `truncatedTail` means the text was cut short. */
export const scrubSecretStrings = (
  raw: string,
  opts?: { readonly truncatedTail?: boolean },
): string => scrub(raw, opts?.truncatedTail === true);

function redactNode(
  value: unknown,
  depth: number,
  maxDepth: number,
  isSecretKey: (key: string) => boolean,
): unknown {
  if (typeof value === "string") return scrubSecretStrings(value);
  if (value === null || typeof value !== "object") return value;
  if (depth >= maxDepth) return "[TRUNCATED_DEPTH]";
  if (Array.isArray(value))
    return value.map((item) => redactNode(item, depth + 1, maxDepth, isSecretKey));
  if (!isPlainObject(value)) return "[REDACTED_NON_PLAIN_OBJECT]";
  const entries = Object.entries(value);
  const shown = entries.map(([key]) => scrubSecretStrings(key));
  const reserved = new Set(entries.filter(([key], i) => shown[i] === key).map(([k]) => k));
  let siblingRedact = false;
  let siblingStructuralOnly = true;
  entries.forEach(([, val], i) => {
    if ((shown[i] !== "name" && shown[i] !== "key") || typeof val !== "string") return;
    const cls = classifyKey(val);
    if (!cls.redact && !(isSecretKey !== isRedactedOutputKey && isSecretKey(val))) return;
    siblingRedact = true;
    siblingStructuralOnly = siblingStructuralOnly && cls.structuralOnly;
  });
  const out = new Map<string, unknown>();
  const cursors = new Map<string, number>();
  entries.forEach(([rawKey, val], i) => {
    const base = shown[i] ?? rawKey;
    let key = base;
    if (key !== rawKey && (reserved.has(key) || out.has(key))) {
      let suffix = cursors.get(base) ?? 2;
      while (reserved.has(`${base}#${suffix}`) || out.has(`${base}#${suffix}`)) suffix += 1;
      cursors.set(base, suffix + 1);
      key = `${base}#${suffix}`;
    }
    const cls = classifyKey(rawKey);
    const isNumOrBool = typeof val === "number" || typeof val === "boolean";
    const keyHit =
      isSecretKey === isRedactedOutputKey
        ? cls.redact || classifyKey(base).redact
        : isSecretKey(rawKey);
    const byKey =
      keyHit &&
      !(typeof val === "boolean" && BOOL_PREFIX_RE.test(base)) &&
      !(isNumOrBool && cls.structuralOnly);
    const bySibling =
      siblingRedact &&
      base === "value" &&
      val !== null &&
      val !== undefined &&
      !(isNumOrBool && siblingStructuralOnly);
    out.set(
      key,
      byKey || bySibling ? REDACTED_VALUE : redactNode(val, depth + 1, maxDepth, isSecretKey),
    );
  });
  return Object.fromEntries(out);
}

/** Prototype-safe recursive object redactor bounded by `maxDepth`. */
export const redactCosmosSecretObject = (
  value: unknown,
  maxDepth = MAX_REDACT_DEPTH,
  isSecretKey: (key: string) => boolean = isRedactedOutputKey,
): unknown => redactNode(value, 0, maxDepth, isSecretKey);

/** Redacts secret string leaves and compact `name`/`key` + `value` siblings without hiding other keys. */
export const redactSecretLeaves = (value: unknown): unknown =>
  redactNode(value, 0, MAX_REDACT_DEPTH, () => false);

/** Scrubs `accessToken` literally and structured secrets, collapsing whitespace and capping length. */
export function sanitizeErrorSnippet(raw: string, accessToken?: string): string {
  const scrubbed = scrub(raw, raw.length > MAX_ERROR_SNIPPET_CHARS, accessToken)
    .replace(/\s+/g, " ")
    .trim();
  if (scrubbed.length <= MAX_ERROR_SNIPPET_CHARS) return scrubbed;
  return `${sliceSafeUtf16(scrubbed, MAX_ERROR_SNIPPET_CHARS - 3)}...`;
}

/** Formats an unknown error into a bounded, scrubbed single-line message. */
export const sanitizeCosmosErrorMessage = (err: unknown): string =>
  sanitizeErrorSnippet(err instanceof Error ? err.message : String(err)) || "Unknown Cosmos error.";
