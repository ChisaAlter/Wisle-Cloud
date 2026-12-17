/**
 * Shell-independent canonical secret redaction engine for Wisle desktop main,
 * first-party vendored plugins (`vendor/dsh-*`), and Harness core verification.
 * Isomorphic with `vendor/deepseek-harness/packages/core/session/src/redaction-core.ts`.
 */
/** @typedef {'tool-output' | 'memory' | 'audit'} RedactionProfile */

export const REDACTED_MARKER = '[REDACTED]';
export const REDACTION_FAILURE_TEXT = '[REDACTION_ERROR: output withheld for safety]';
export const MIN_ACTIVE_SECRET_LENGTH = 8;
export const REDACTION_PROFILES = Object.freeze(['tool-output', 'memory', 'audit']);
export const DEFAULT_REDACTION_PROFILE = 'tool-output';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const GIT_SHA40_RE = /^[0-9a-f]{40}$/i;
const ALREADY_REDACTED_RE = /^\[(?:redacted|redacted-secret|redacted-credential)\]$/i;
const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----/;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,64}PRIVATE KEY-----/;
const PEM_END_CARRY_CHARS = 96;
const DEFAULT_MAX_DEPTH = Number.POSITIVE_INFINITY;
const DEFAULT_MAX_NODES = 50_000;
const BINARY_STREAM_THRESHOLD = 256 * 1024;
const BINARY_STREAM_CHUNK_BYTES = 64 * 1024;

export const SECRET_KEY_NAME_RE = /(?:secret|token|password|passwd|apikey|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|webhook[_-]?secret|account[_-]?key|authorization|cookie|private[_-]?key|credential)/i;
const SECRET_ASSIGNMENT_KEY =
  '(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|webhook[_-]?secret|account[_-]?key|private[_-]?key|secret|token|password|passwd|cookie)';

const BARE_URL_NON_CREDENTIAL_PREFIXES = new Set([
  'npm', 'pnpm', 'yarn', 'jsr', 'pkg', 'package', 'workspace', 'catalog',
  'mailto', 'email', 'mail', 'author', 'contact', 'maintainer', 'from', 'to', 'cc', 'bcc',
  'docker', 'oci', 'image',
]);
const BARE_URL_HOST_PREFIX_RE = /^(localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/;
const SEMVER_HOST_RE = /^\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.-]+)?$/;

export const SECRET_TOKEN_PATTERNS = Object.freeze([
  /-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY-----|$)/g,
  /\bBearer[ \t]+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{16,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
]);

export const CREDENTIAL_URL_PATTERNS = Object.freeze([
  /((?:https?|wss?|ftps?|sftp|ssh|postgres(?:ql)?|mysql|rediss?|amqps?|mongodb(?:\+srv)?|ldaps?|smtps?|imaps?|pop3s?|nats|mqtts?|socks5h?|clickhouse):\/\/)([^:@/\s?#]{0,128}):([^@/\s?#]+)@/gi,
  /(?<![A-Za-z0-9._%+-])([A-Za-z][A-Za-z0-9._%+-]{0,127}):([^\s@/:?#]{4,256})@(?=(?:localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?:[:/?#\s'"),;\]]|$))/g,
]);

export const SECRET_ASSIGNMENT_PATTERN = new RegExp(
  `((?:["']?\\b${SECRET_ASSIGNMENT_KEY}\\b["']?)\\s*[:=]\\s*)(?:"((?:\\\\.|[^"\\\\\\r\\n]){1,4096})"|'((?:\\\\.|[^'\\\\\\r\\n]){1,4096})'|(['"]?)(\\[(?:redacted|redacted-secret|redacted-credential)\\](?=$|[\\s'",;&\\}\\]])|(?:\\[(?:redacted|redacted-secret|redacted-credential)\\])+[^\\s'",;&\\}\\]]+|[^\\s'",;&\\}\\]]{6,}))`,
  'gi',
);

const STREAM_SENSITIVE_TOKEN_RE = /(?:^|[\s"'=:(])(?:eyJ[A-Za-z0-9_-]{8,}|(?:sk-(?:proj-|ant-|live-|test-)?|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|AIza|AKIA)[A-Za-z0-9_-]*)/;
const STREAM_SENSITIVE_BEARER_RE = /\bBearer[ \t]+\S/i;
const STREAM_SENSITIVE_PROTO_URL_RE = /(?:https?|wss?|ftps?|sftp|ssh|postgres(?:ql)?|mysql|rediss?|amqps?|mongodb(?:\+srv)?|ldaps?|smtps?|imaps?|pop3s?|nats|mqtts?|socks5h?|clickhouse):\/\//i;
const STREAM_PARTIAL_PEM_RE = /-----BEGIN(?: [A-Z0-9 ]{0,64})?(?:PRIVATE KEY)?-{0,5}$|-{1,5}$/;
const STREAM_ASSIGNMENT_PREFIX_RE = new RegExp(`(?:^|[\\s{"',;(])["']?\\b${SECRET_ASSIGNMENT_KEY}\\b["']?\\s*[:=]`, 'i');
const STREAM_OPEN_ASSIGNMENT_TAIL_RE = new RegExp(`["']?\\b${SECRET_ASSIGNMENT_KEY}\\b["']?\\s*[:=]\\s*(?:"(?:\\\\.|[^"\\\\\\r\\n])*|'(?:\\\\.|[^'\\\\\\r\\n])*|[ \\t]*)$`, 'i');

/** @param {string | undefined} raw @param {RedactionProfile} fallback @returns {RedactionProfile} */
function resolveProfile(raw, fallback) {
  const chosen = raw === undefined ? fallback : raw;
  if (chosen !== 'tool-output' && chosen !== 'memory' && chosen !== 'audit') throw new Error(`Unsupported redaction profile: ${String(chosen)}`);
  return chosen;
}

/** @param {unknown} value @returns {boolean} */
export function isBenignIdentifier(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  return UUID_RE.test(trimmed) || GIT_SHA40_RE.test(trimmed);
}

/** @param {string} value @returns {string} */
function encodeUtf8ToBase64(value) {
  const NodeBuffer = globalThis.Buffer;
  if (NodeBuffer && typeof NodeBuffer.from === 'function') return NodeBuffer.from(value, 'utf8').toString('base64');
  const bytes = new globalThis.TextEncoder().encode(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return globalThis.btoa(binary);
}

/** @param {string} secret @returns {string[]} */
export function deriveSecretVariants(secret) {
  if (typeof secret !== 'string' || secret.length < MIN_ACTIVE_SECRET_LENGTH) return [];
  /** @type {Set<string>} */
  const variants = new Set([secret]);
  try {
    const uri = encodeURIComponent(secret);
    if (uri.length >= MIN_ACTIVE_SECRET_LENGTH) variants.add(uri);
    const plusUri = uri.replaceAll('%20', '+');
    if (plusUri.length >= MIN_ACTIVE_SECRET_LENGTH) variants.add(plusUri);
  } catch { /* Lone surrogates keep literal + base64 variants. */ }
  const b64 = encodeUtf8ToBase64(secret);
  if (b64.length >= MIN_ACTIVE_SECRET_LENGTH) variants.add(b64);
  const b64NoPad = b64.replace(/=+$/, '');
  if (b64NoPad.length >= MIN_ACTIVE_SECRET_LENGTH) variants.add(b64NoPad);
  const b64Url = b64NoPad.replaceAll('+', '-').replaceAll('/', '_');
  if (b64Url.length >= MIN_ACTIVE_SECRET_LENGTH) variants.add(b64Url);
  return [...variants].sort((a, b) => b.length - a.length);
}

export function createSecretPool() {
  /** @type {Map<string, string[]>} */
  const entries = new Map();
  let anonSeq = 0;
  /** @type {string[] | null} */
  let cachedVariants = null;
  const invalidate = () => { cachedVariants = null; };
  /** @param {string} idOrSecret @param {string} [maybeSecret] */
  function register(idOrSecret, maybeSecret) {
    const hasExplicitId = maybeSecret !== undefined;
    const secret = hasExplicitId ? maybeSecret : idOrSecret;
    if (typeof secret !== 'string' || secret.length < MIN_ACTIVE_SECRET_LENGTH) return null;
    const id = hasExplicitId ? String(idOrSecret) : `anon:${++anonSeq}`;
    entries.set(id, deriveSecretVariants(secret));
    invalidate();
    return id;
  }
  /** @param {string} id */
  const unregister = (id) => { const del = entries.delete(String(id)); if (del) invalidate(); return del; };
  function snapshotVariants() {
    if (cachedVariants !== null) return cachedVariants;
    /** @type {Set<string>} */
    const all = new Set();
    for (const list of entries.values()) for (const v of list) all.add(v);
    cachedVariants = [...all].sort((a, b) => b.length - a.length);
    return cachedVariants;
  }
  return Object.freeze({
    register, unregister, has: (/** @type {string} */ id) => entries.has(String(id)),
    clear: () => { entries.clear(); invalidate(); }, size: () => entries.size, snapshotVariants,
  });
}
/** @param {string} input @param {string} rep */
function applyBroadSecretRules(input, rep) {
  let text = input;
  let hits = 0;
  const bareUrlRe = CREDENTIAL_URL_PATTERNS[1];
  bareUrlRe.lastIndex = 0;
  text = text.replace(bareUrlRe, (full, user, pass, offset, wholeString) => {
    if (ALREADY_REDACTED_RE.test(pass) || BARE_URL_NON_CREDENTIAL_PREFIXES.has(String(user).toLowerCase())) return full;
    const hostMatch = BARE_URL_HOST_PREFIX_RE.exec(wholeString.slice(offset + full.length));
    if (hostMatch && SEMVER_HOST_RE.test(hostMatch[1])) return full;
    hits += 1;
    return `${rep}@`;
  });
  SECRET_ASSIGNMENT_PATTERN.lastIndex = 0;
  text = text.replace(SECRET_ASSIGNMENT_PATTERN, (full, prefix, dqVal, sqVal, unquotedQuote, bareVal) => {
    if (dqVal !== undefined) { if (ALREADY_REDACTED_RE.test(dqVal) || dqVal.trim().length < 6) return full; hits += 1; return `${prefix}"${rep}"`; }
    if (sqVal !== undefined) { if (ALREADY_REDACTED_RE.test(sqVal) || sqVal.trim().length < 6) return full; hits += 1; return `${prefix}'${rep}'`; }
    if (bareVal !== undefined && !ALREADY_REDACTED_RE.test(bareVal)) { hits += 1; return `${prefix}${unquotedQuote ?? ''}${rep}`; }
    return full;
  });
  return { text, hits };
}

/** @param {object} value */
const isPlainObject = (value) => { const proto = Object.getPrototypeOf(value); return proto === Object.prototype || proto === null; };
/** @param {unknown} value @returns {value is Uint8Array} */
const isBufferOrUint8Array = (value) => Boolean(globalThis.Buffer?.isBuffer?.(value)) || value instanceof Uint8Array;
/** @param {unknown} value @returns {value is ArrayBuffer | ArrayBufferView} */
const isBinaryContainer = (value) => value instanceof ArrayBuffer || ArrayBuffer.isView(value);
/** @param {unknown} value */
const isSensitiveValueForKey = (value) => (typeof value === 'string' && value.length > 0 && !ALREADY_REDACTED_RE.test(value))
  || (isBufferOrUint8Array(value) && value.byteLength > 0);

/** @param {string} str @param {number} beforeIndex */
function lastWhitespaceIndex(str, beforeIndex) {
  for (let i = Math.min(beforeIndex, str.length) - 1; i >= 0; i -= 1) {
    const c = str.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 11) return i;
  }
  return -1;
}

/** @param {string} combined @param {number} initialCut @param {readonly string[]} activeVariants */
function adjustCutForActiveVariants(combined, initialCut, activeVariants) {
  let cut = initialCut;
  if (cut <= 0 || activeVariants.length === 0) return cut;
  let moved = true;
  while (moved && cut > 0) {
    moved = false;
    for (const variant of activeVariants) {
      if (!variant || variant.length < 2) continue;
      const found = combined.indexOf(variant, Math.max(0, cut - variant.length + 1));
      if (found !== -1 && found < cut && found + variant.length > cut) { cut = found; moved = true; }
    }
  }
  return cut;
}

/** @param {string} combined @param {number} maxCut */
function clampPemTailGuard(combined, maxCut) {
  const tailLineStart = combined.lastIndexOf('\n') + 1;
  const tailDashIdx = combined.indexOf('-----', Math.max(tailLineStart, combined.length - PEM_END_CARRY_CHARS));
  if (tailDashIdx !== -1 && combined.length - tailDashIdx <= PEM_END_CARRY_CHARS) return Math.min(maxCut, tailDashIdx);
  const trailingDashes = /-{1,4}$/.exec(combined);
  return trailingDashes && trailingDashes.index < maxCut ? trailingDashes.index : maxCut;
}

/** @param {string} combined @param {number} targetCut @param {RedactionProfile} profile */
function findSafeStreamCut(combined, targetCut, profile) {
  const maxCut = clampPemTailGuard(combined, Math.max(0, Math.min(targetCut, combined.length)));
  if (maxCut <= 0) return 0;
  if (profile === 'memory' || profile === 'audit') {
    const nlIdx = combined.lastIndexOf('\n', maxCut - 1);
    if (nlIdx !== -1) return nlIdx + 1;
  }
  let cut = lastWhitespaceIndex(combined, maxCut) + 1;
  while (cut > 0) {
    const prefix = combined.slice(0, cut);
    const trimmedHoriz = prefix.replace(/[ \t]+$/, '');
    if (/\bBearer$/i.test(trimmedHoriz)) { cut = lastWhitespaceIndex(combined, trimmedHoriz.length - 6) + 1; continue; }
    const lineStart = prefix.lastIndexOf('\n') + 1;
    const linePrefix = prefix.slice(lineStart);
    const dashPos = linePrefix.lastIndexOf('-----');
    if (dashPos !== -1 && (cut - (lineStart + dashPos)) < PEM_END_CARRY_CHARS) { cut = lineStart + dashPos; continue; }
    if (profile === 'memory' || profile === 'audit') {
      const openAssign = STREAM_OPEN_ASSIGNMENT_TAIL_RE.exec(linePrefix);
      if (openAssign) { cut = lineStart + openAssign.index; continue; }
    }
    break;
  }
  return cut;
}

/** @param {string} text @param {RedactionProfile} profile */
function classifySensitiveStreamPrefix(text, profile) {
  if (STREAM_SENSITIVE_TOKEN_RE.test(text) || STREAM_SENSITIVE_BEARER_RE.test(text)
      || STREAM_SENSITIVE_PROTO_URL_RE.test(text) || STREAM_PARTIAL_PEM_RE.test(text)) {
    return { sensitive: true, quotedAssignment: false };
  }
  if ((profile === 'memory' || profile === 'audit') && STREAM_ASSIGNMENT_PREFIX_RE.test(text)) {
    return { sensitive: true, quotedAssignment: STREAM_OPEN_ASSIGNMENT_TAIL_RE.test(text) && /[:=]\s*["']/.test(text) };
  }
  return { sensitive: false, quotedAssignment: false };
}

/** @param {any} streamOptions @param {any} deps */
function buildStreamRedactor(streamOptions, deps) {
  const { defaultProfile, marker, resolveActiveVariants, redactText } = deps;
  const streamProfile = resolveProfile(streamOptions.profile, defaultProfile);
  const rep = typeof streamOptions.marker === 'string' && streamOptions.marker ? streamOptions.marker : marker;
  const minLookbehind = Math.max(96, streamOptions.lookbehindChars ?? 256);
  const extraSecrets = streamOptions.extraSecrets;
  const textOpts = extraSecrets !== undefined ? { profile: streamProfile, marker: rep, extraSecrets } : { profile: streamProfile, marker: rep };
  const state = { rawBuffer: '', inPemBlock: false, pemEndCarry: '', inOversizedSecret: false, oversizedStopQuoted: false };

  function currentOverlap() {
    const variants = resolveActiveVariants(extraSecrets);
    return Math.max(minLookbehind, (variants.length > 0 ? variants[0].length : 0) + 16);
  }
  /** @param {string} input */
  function consumePemChunk(input) {
    const searchBuf = state.pemEndCarry + input;
    const endMatch = PEM_END_RE.exec(searchBuf);
    if (!endMatch) { state.pemEndCarry = searchBuf.slice(-PEM_END_CARRY_CHARS); return null; }
    state.inPemBlock = false;
    state.pemEndCarry = '';
    return searchBuf.slice(endMatch.index + endMatch[0].length);
  }
  /** @param {string} input */
  function consumeOversized(input) {
    const stopMatch = (state.oversizedStopQuoted ? /[\r\n"']/ : /\s/).exec(input);
    if (!stopMatch) return null;
    const resumeIdx = state.oversizedStopQuoted && (stopMatch[0] === '"' || stopMatch[0] === "'") ? stopMatch.index + 1 : stopMatch.index;
    state.inOversizedSecret = false;
    state.oversizedStopQuoted = false;
    return input.slice(resumeIdx);
  }
  /** @param {string} combined @param {number} cut @param {string} emitted @param {boolean} redacted */
  function emitCutSlice(combined, cut, emitted, redacted) {
    const res = redactText(combined.slice(0, cut), textOpts);
    state.rawBuffer = combined.slice(cut);
    if (!res.ok) return { ok: false, text: res.text, redacted: true };
    return { ok: true, text: emitted + res.text, redacted: redacted || res.redacted };
  }
  /** @param {string} combined @param {number} overlap @param {readonly string[]} activeVariants @param {string} emitted @param {boolean} redacted */
  function handleUnsplittable(combined, overlap, activeVariants, emitted, redacted) {
    const maxHoldChars = Math.max(overlap, streamOptions.maxHoldChars ?? 8192);
    const maxSensitiveHold = Math.max(maxHoldChars, 16384);
    const { sensitive, quotedAssignment } = classifySensitiveStreamPrefix(combined, streamProfile);
    /** @param {number} limit @param {boolean} quoted */
    const holdOrSwallow = (limit, quoted) => {
      if (combined.length < limit) { state.rawBuffer = combined; return { ok: true, text: emitted, redacted }; }
      state.inOversizedSecret = true;
      state.oversizedStopQuoted = quoted;
      state.rawBuffer = '';
      return { ok: true, text: emitted + rep, redacted: true };
    };
    if (sensitive) return holdOrSwallow(maxSensitiveHold, quotedAssignment);
    if (combined.length < maxHoldChars) { state.rawBuffer = combined; return { ok: true, text: emitted, redacted }; }
    const forcedCut = adjustCutForActiveVariants(combined, combined.length - overlap, activeVariants);
    return forcedCut <= 0 ? holdOrSwallow(maxSensitiveHold, false) : emitCutSlice(combined, forcedCut, emitted, redacted);
  }

  /** @param {string} chunk */
  function push(chunk) {
    let pending = String(chunk ?? '');
    let emitted = '';
    let redacted = false;
    while (pending.length > 0) {
      if (state.inPemBlock) {
        redacted = true;
        const afterEnd = consumePemChunk(pending);
        if (afterEnd === null) return { ok: true, text: emitted, redacted: true };
        pending = afterEnd; continue;
      }
      if (state.inOversizedSecret) {
        redacted = true;
        const afterSecret = consumeOversized(pending);
        if (afterSecret === null) return { ok: true, text: emitted, redacted: true };
        pending = afterSecret; continue;
      }
      const combined = state.rawBuffer + pending;
      state.rawBuffer = ''; pending = '';
      const beginMatch = PEM_BEGIN_RE.exec(combined);
      if (beginMatch) {
        const before = combined.slice(0, beginMatch.index);
        const afterBegin = combined.slice(beginMatch.index + beginMatch[0].length);
        state.inPemBlock = true; state.pemEndCarry = ''; redacted = true;
        if (before.length > 0) {
          const resBefore = redactText(before, textOpts);
          if (!resBefore.ok) {
            const afterEnd = consumePemChunk(afterBegin);
            if (afterEnd !== null) state.rawBuffer = afterEnd;
            return { ok: false, text: resBefore.text, redacted: true };
          }
          emitted += resBefore.text;
        }
        emitted += rep; pending = afterBegin; continue;
      }
      const overlap = currentOverlap();
      if (combined.length <= overlap) { state.rawBuffer = combined; return { ok: true, text: emitted, redacted }; }
      const activeVariants = resolveActiveVariants(extraSecrets);
      const cut = adjustCutForActiveVariants(combined, findSafeStreamCut(combined, combined.length - overlap, streamProfile), activeVariants);
      return cut > 0 ? emitCutSlice(combined, cut, emitted, redacted) : handleUnsplittable(combined, overlap, activeVariants, emitted, redacted);
    }
    return { ok: true, text: emitted, redacted };
  }

  function flush() {
    if (state.inPemBlock || state.inOversizedSecret) {
      Object.assign(state, { inPemBlock: false, pemEndCarry: '', inOversizedSecret: false, oversizedStopQuoted: false, rawBuffer: '' });
      return { ok: true, text: '', redacted: true };
    }
    if (!state.rawBuffer) return { ok: true, text: '', redacted: false };
    const tail = state.rawBuffer;
    state.rawBuffer = '';
    const res = redactText(tail, textOpts);
    return { ok: res.ok, text: res.text, redacted: res.redacted };
  }

  return Object.freeze({ push, flush });
}

/** @param {ArrayBuffer | ArrayBufferView} bin @param {string} outText */
function encodeBinaryOutput(bin, outText) {
  const encoded = new globalThis.TextEncoder().encode(outText);
  if (globalThis.Buffer?.isBuffer?.(bin)) return globalThis.Buffer.from(encoded);
  if (bin instanceof ArrayBuffer) return encoded.buffer.slice(encoded.byteOffset, encoded.byteOffset + encoded.byteLength);
  return encoded;
}

/** @param {Uint8Array} bytes @param {any} textOpts @param {any} createStreamRedactor */
function streamDecodeAndRedact(bytes, textOpts, createStreamRedactor) {
  const decoder = new globalThis.TextDecoder('utf-8', { fatal: false });
  const stream = createStreamRedactor(textOpts);
  /** @type {string[]} */
  const parts = [];
  let didRedact = false;
  /** @param {{ ok: boolean, redacted: boolean, text: string }} res */
  const consume = (res) => {
    if (!res.ok) return false;
    if (res.redacted) didRedact = true;
    if (res.text) parts.push(res.text);
    return true;
  };
  for (let offset = 0; offset < bytes.byteLength; offset += BINARY_STREAM_CHUNK_BYTES) {
    const chunkText = decoder.decode(bytes.subarray(offset, Math.min(offset + BINARY_STREAM_CHUNK_BYTES, bytes.byteLength)), { stream: true });
    if (chunkText && !consume(stream.push(chunkText))) return { ok: false, redacted: true, text: '' };
  }
  const finalText = decoder.decode();
  if (finalText && !consume(stream.push(finalText))) return { ok: false, redacted: true, text: '' };
  if (!consume(stream.flush())) return { ok: false, redacted: true, text: '' };
  return { ok: true, redacted: didRedact, text: parts.join('') };
}

/** @param {ArrayBuffer | ArrayBufferView} bin @param {any} ctx */
function redactBinaryLeaf(bin, ctx) {
  try {
    const bytes = bin instanceof ArrayBuffer ? new Uint8Array(bin) : new Uint8Array(bin.buffer, bin.byteOffset, bin.byteLength);
    if (bytes.byteLength === 0) return { value: bin, redacted: false, failed: false };
    const res = bytes.byteLength <= BINARY_STREAM_THRESHOLD
      ? ctx.redactText(new globalThis.TextDecoder('utf-8', { fatal: false }).decode(bytes), ctx.textOpts)
      : streamDecodeAndRedact(bytes, ctx.textOpts, ctx.createStreamRedactor);
    if (!res.ok) { const code = res.errorCode ?? 'REDACTION_ENGINE_FAILURE'; ctx.markFailure(code); return { value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: code }; }
    if (!res.redacted) return { value: bin, redacted: false, failed: false };
    ctx.totalRedacted = true;
    return { value: encodeBinaryOutput(bin, res.text), redacted: true, failed: false };
  } catch { ctx.markFailure('REDACTION_ENGINE_FAILURE'); return { value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: 'REDACTION_ENGINE_FAILURE' }; }
}

/** @param {URLSearchParams} params @param {any} ctx */
function redactUrlSearchParamsLeaf(params, ctx) {
  try {
    const out = new URLSearchParams();
    let didRedact = false; let didFail = false;
    /** @type {string | undefined} */
    let errCode;
    /** @param {string} raw */
    const redactPart = (raw) => {
      const res = ctx.redactText(raw, ctx.textOpts);
      if (!res.ok) { didFail = true; didRedact = true; errCode ??= res.errorCode; ctx.markFailure(res.errorCode); return REDACTION_FAILURE_TEXT; }
      if (res.redacted) { didRedact = true; ctx.totalRedacted = true; }
      return res.text;
    };
    for (const [k, v] of params.entries()) {
      const safeK = redactPart(k);
      const maskVal = ctx.redactKeyValues && SECRET_KEY_NAME_RE.test(k) && v.length > 0 && !ALREADY_REDACTED_RE.test(v);
      let safeV;
      if (maskVal) { safeV = ctx.rep; didRedact = true; ctx.totalRedacted = true; }
      else safeV = redactPart(v);
      out.append(safeK, safeV);
    }
    const encoded = out.toString();
    return { value: ctx.maxStringLength > 0 && encoded.length > ctx.maxStringLength ? encoded.slice(0, ctx.maxStringLength) : encoded, redacted: didRedact, failed: didFail, errorCode: errCode };
  } catch { ctx.markFailure('REDACTION_ENGINE_FAILURE'); return { value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: 'REDACTION_ENGINE_FAILURE' }; }
}

/** @param {unknown} node @param {number} depth @param {any} ctx */
function tryLeafValue(node, depth, ctx) {
  if (node === null || node === undefined || typeof node === 'number' || typeof node === 'boolean') return { done: true, value: node, redacted: false, failed: false, hitDepth: false, hitCycle: false };
  if (typeof node === 'string') return { done: true, ...ctx.redactStringLeaf(node), hitDepth: false, hitCycle: false };
  if (typeof node !== 'object') { ctx.markFailure('REDACTION_ENGINE_FAILURE'); return { done: true, value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: 'REDACTION_ENGINE_FAILURE', hitDepth: false, hitCycle: false }; }
  if (node instanceof Date) return { done: true, value: new Date(node.getTime()), redacted: false, failed: false, hitDepth: false, hitCycle: false };
  if (node instanceof RegExp) {
    const res = ctx.redactText(node.toString(), ctx.textOpts);
    if (!res.ok) { ctx.markFailure(res.errorCode); return { done: true, value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: res.errorCode, hitDepth: false, hitCycle: false }; }
    if (res.redacted) { ctx.totalRedacted = true; return { done: true, value: res.text, redacted: true, failed: false, hitDepth: false, hitCycle: false }; }
    return { done: true, value: node, redacted: false, failed: false, hitDepth: false, hitCycle: false };
  }
  if (node instanceof URL) return { done: true, ...ctx.redactStringLeaf(node.href), hitDepth: false, hitCycle: false };
  if (node instanceof URLSearchParams) return { done: true, ...redactUrlSearchParamsLeaf(node, ctx), hitDepth: false, hitCycle: false };
  if (isBinaryContainer(node)) return { done: true, ...redactBinaryLeaf(node, ctx), hitDepth: false, hitCycle: false };
  if (depth > ctx.maxDepth) return { done: true, value: '[TRUNCATED]', redacted: false, failed: false, hitDepth: true, hitCycle: false };
  return { done: false };
}

/** @param {any} container */
function collectErrorPairs(container) {
  /** @type {Array<[string, unknown, boolean]>} */
  const pairs = [];
  const seenKeys = new Set();
  /** @param {string} k */
  const addProp = (k) => {
    if (seenKeys.has(k)) return;
    seenKeys.add(k);
    try { const v = container[k]; if (v !== undefined) pairs.push([k, v, false]); }
    catch { pairs.push([k, REDACTION_FAILURE_TEXT, true]); }
  };
  addProp('name');
  addProp('message');
  addProp('stack');
  if ('cause' in container) addProp('cause');
  if (Array.isArray(container.errors)) addProp('errors');
  for (const k of Object.keys(container)) addProp(k);
  return pairs;
}

/** @param {object} container @param {number} depth @param {any} ctx */
function makeContainerFrame(container, depth, ctx) {
  ctx.visitedNodes += 1;
  if (ctx.visitedNodes > ctx.maxNodes) { ctx.markFailure('REDACTION_NODE_BUDGET_EXCEEDED'); return null; }
  const base = { source: container, depth, index: 0, subRedacted: false, subFailed: false, subErrorCode: undefined, hitDepth: false, hitCycle: false, maxChildHeight: 0 };
  if (Array.isArray(container)) {
    const len = Math.min(container.length, ctx.maxArrayLength);
    const truncated = container.length > ctx.maxArrayLength;
    return { ...base, kind: 'array', len, out: truncated ? container.slice(0, len) : null, changed: truncated, pendingIdx: -1, pendingOrig: undefined };
  }
  if (container instanceof Map) {
    const entries = [];
    for (const entry of container.entries()) { if (entries.length >= ctx.maxArrayLength) break; entries.push(entry); }
    return { ...base, kind: 'map', entries, stage: 'key', currentKey: undefined, out: new Map() };
  }
  if (container instanceof Set) {
    const items = [];
    for (const item of container.values()) { if (items.length >= ctx.maxArrayLength) break; items.push(item); }
    return { ...base, kind: 'set', items, out: new Set() };
  }
  if (container instanceof Error) return { ...base, kind: 'error', pairs: collectErrorPairs(container), out: {}, pendingKey: '' };
  return { ...base, kind: 'object', isClassInstance: !isPlainObject(container), keys: Object.keys(container), out: null, changed: false, pendingKey: '', pendingOrig: undefined };
}

/** @param {any} frame @param {number} upto */
function ensureArrayOut(frame, upto) {
  if (frame.out === null) {
    const copy = new Array(frame.len);
    for (let i = 0; i < upto; i += 1) copy[i] = frame.source[i];
    frame.out = copy;
  }
  return frame.out;
}

/** @param {any} frame @param {number} upto */
function ensureObjectOut(frame, upto) {
  if (frame.out === null) {
    const proto = frame.isClassInstance ? Object.prototype : Object.getPrototypeOf(frame.source);
    const copy = proto === null ? Object.create(null) : {};
    for (let i = 0; i < upto; i += 1) copy[frame.keys[i]] = frame.source[frame.keys[i]];
    frame.out = copy;
  }
  return frame.out;
}

/** @param {any} parent @param {any} res */
function applyChildToParent(parent, res) {
  if (res.redacted) parent.subRedacted = true;
  if (res.failed) { parent.subFailed = true; parent.subErrorCode ??= res.errorCode; }
  if (res.hitDepth) parent.hitDepth = true;
  if (res.hitCycle) parent.hitCycle = true;
  if (res.height + 1 > parent.maxChildHeight) parent.maxChildHeight = res.height + 1;
  if (parent.kind === 'array') {
    if (!Object.is(res.value, parent.pendingOrig)) { ensureArrayOut(parent, parent.pendingIdx)[parent.pendingIdx] = res.value; parent.changed = true; }
    else if (parent.out !== null) parent.out[parent.pendingIdx] = res.value;
  } else if (parent.kind === 'object') {
    if (!Object.is(res.value, parent.pendingOrig)) { ensureObjectOut(parent, parent.index - 1)[parent.pendingKey] = res.value; parent.changed = true; }
    else if (parent.out !== null) parent.out[parent.pendingKey] = res.value;
  } else if (parent.kind === 'error') { parent.out[parent.pendingKey] = res.value; }
  else if (parent.kind === 'set') { parent.out.add(res.value); }
  else if (parent.stage === 'key') { parent.currentKey = res.value; parent.stage = 'value'; }
  else { parent.out.set(parent.currentKey, res.value); parent.stage = 'key'; parent.index += 1; }
}

/** @param {any} frame */
function isFrameDone(frame) {
  if (frame.kind === 'array') return frame.index >= frame.len;
  if (frame.kind === 'object') return frame.index >= frame.keys.length;
  if (frame.kind === 'error') return frame.index >= frame.pairs.length;
  if (frame.kind === 'set') return frame.index >= frame.items.length;
  return frame.index >= frame.entries.length;
}

/** @param {unknown} child @param {number} childDepth @param {any} ctx */
function resolveChildNode(child, childDepth, ctx) {
  const leaf = tryLeafValue(child, childDepth, ctx);
  if (leaf.done) return { pushed: false, ...leaf, height: 0 };
  if (ctx.activeAncestors.has(child)) {
    return { pushed: false, value: '[CIRCULAR]', redacted: false, failed: false, errorCode: undefined, hitDepth: false, hitCycle: true, height: 0 };
  }
  const cached = ctx.memo.get(child);
  if (cached && childDepth + cached.height <= ctx.maxDepth) {
    if (cached.redacted) ctx.totalRedacted = true;
    if (cached.failed) ctx.markFailure(cached.errorCode ?? 'REDACTION_ENGINE_FAILURE');
    return { pushed: false, ...cached, hitDepth: false, hitCycle: false };
  }
  const nextFrame = makeContainerFrame(/** @type {object} */ (child), childDepth, ctx);
  if (nextFrame === null) {
    return { pushed: false, value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: 'REDACTION_NODE_BUDGET_EXCEEDED', hitDepth: false, hitCycle: false, height: 0 };
  }
  ctx.activeAncestors.add(child);
  ctx.stack.push(nextFrame);
  return { pushed: true };
}

/** @param {any} frame @param {any} ctx */
function stepObjectFrame(frame, ctx) {
  const slotIdx = frame.index++;
  const key = frame.keys[slotIdx];
  let child;
  try { child = frame.source[key]; }
  catch {
    ctx.markFailure('REDACTION_ENGINE_FAILURE');
    ensureObjectOut(frame, slotIdx)[key] = REDACTION_FAILURE_TEXT;
    Object.assign(frame, { changed: true, subRedacted: true, subFailed: true, subErrorCode: frame.subErrorCode ?? 'REDACTION_ENGINE_FAILURE' });
    return;
  }
  if (ctx.redactKeyValues && SECRET_KEY_NAME_RE.test(key) && isSensitiveValueForKey(child)) {
    ctx.totalRedacted = true;
    ensureObjectOut(frame, slotIdx)[key] = ctx.rep;
    Object.assign(frame, { changed: true, subRedacted: true });
    return;
  }
  frame.pendingKey = key;
  frame.pendingOrig = child;
  const resolved = resolveChildNode(child, frame.depth + 1, ctx);
  if (!resolved.pushed) applyChildToParent(frame, resolved);
}

/** @param {any} frame @param {any} ctx */
function stepFrame(frame, ctx) {
  if (frame.kind === 'object') { stepObjectFrame(frame, ctx); return; }
  if (frame.kind === 'array') {
    const slotIdx = frame.index++;
    const child = frame.source[slotIdx];
    frame.pendingIdx = slotIdx; frame.pendingOrig = child;
    const resolved = resolveChildNode(child, frame.depth + 1, ctx);
    if (!resolved.pushed) applyChildToParent(frame, resolved);
    return;
  }
  if (frame.kind === 'set') {
    const resolved = resolveChildNode(frame.items[frame.index++], frame.depth + 1, ctx);
    if (!resolved.pushed) applyChildToParent(frame, resolved);
    return;
  }
  if (frame.kind === 'map') {
    const [rawK, rawV] = frame.entries[frame.index];
    if (frame.stage === 'key') {
      const resolved = resolveChildNode(rawK, frame.depth + 1, ctx);
      if (!resolved.pushed) applyChildToParent(frame, resolved);
    } else if (ctx.redactKeyValues && typeof rawK === 'string' && SECRET_KEY_NAME_RE.test(rawK) && isSensitiveValueForKey(rawV)) {
      ctx.totalRedacted = true;
      applyChildToParent(frame, { value: ctx.rep, redacted: true, failed: false, errorCode: undefined, hitDepth: false, hitCycle: false, height: 0 });
    } else {
      const resolved = resolveChildNode(rawV, frame.depth + 1, ctx);
      if (!resolved.pushed) applyChildToParent(frame, resolved);
    }
    return;
  }
  const [key, rawVal, getterFailed] = frame.pairs[frame.index++];
  frame.pendingKey = key;
  if (getterFailed) { ctx.markFailure('REDACTION_ENGINE_FAILURE'); applyChildToParent(frame, { value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: 'REDACTION_ENGINE_FAILURE', hitDepth: false, hitCycle: false, height: 0 }); return; }
  if (ctx.redactKeyValues && SECRET_KEY_NAME_RE.test(key) && isSensitiveValueForKey(rawVal)) { ctx.totalRedacted = true; applyChildToParent(frame, { value: ctx.rep, redacted: true, failed: false, errorCode: undefined, hitDepth: false, hitCycle: false, height: 0 }); return; }
  const resolved = resolveChildNode(rawVal, frame.depth + 1, ctx);
  if (!resolved.pushed) applyChildToParent(frame, resolved);
}

/** @param {unknown} value @param {any} ctx */
function finishResult(value, ctx) {
  const ok = !ctx.totalFailed;
  return ctx.firstErrorCode !== undefined
    ? { ok, value, redacted: ctx.totalRedacted, hadFailure: ctx.totalFailed, errorCode: ctx.firstErrorCode }
    : { ok, value, redacted: ctx.totalRedacted, hadFailure: ctx.totalFailed };
}

/** @param {RedactionProfile} profile @param {any} options @param {any} deps */
function createWalkContext(profile, options, deps) {
  const rep = typeof options.marker === 'string' && options.marker ? options.marker : deps.marker;
  const textOpts = options.extraSecrets !== undefined ? { profile, marker: rep, extraSecrets: options.extraSecrets } : { profile, marker: rep };
  const ctx = {
    redactKeyValues: profile === 'memory' || profile === 'audit', rep,
    maxDepth: options.maxDepth ?? DEFAULT_MAX_DEPTH, maxArrayLength: options.maxArrayLength ?? Number.POSITIVE_INFINITY,
    maxStringLength: options.maxStringLength ?? 0, maxNodes: options.maxNodes ?? DEFAULT_MAX_NODES,
    textOpts, redactText: deps.redactText, createStreamRedactor: deps.createStreamRedactor,
    totalRedacted: false, totalFailed: false,
    firstErrorCode: /** @type {string | undefined} */ (undefined),
    visitedNodes: 0, activeAncestors: new Set(), memo: new Map(),
    stack: /** @type {any[]} */ ([]),
    /** @param {string} code */
    markFailure(code) { ctx.totalFailed = true; ctx.totalRedacted = true; ctx.firstErrorCode ??= code; },
    /** @param {string} str */
    redactStringLeaf(str) {
      const res = deps.redactText(str, textOpts);
      if (!res.ok) { ctx.markFailure(res.errorCode); return { value: REDACTION_FAILURE_TEXT, redacted: true, failed: true, errorCode: res.errorCode }; }
      if (res.redacted) ctx.totalRedacted = true;
      const out = ctx.maxStringLength > 0 && res.text.length > ctx.maxStringLength ? res.text.slice(0, ctx.maxStringLength) : res.text;
      return { value: out, redacted: res.redacted, failed: false };
    },
  };
  return ctx;
}

/** @param {any} frame @param {any} ctx */
function completeTopFrame(frame, ctx) {
  ctx.stack.pop();
  ctx.activeAncestors.delete(frame.source);
  const finished = (frame.kind === 'array' || frame.kind === 'object')
    ? (frame.changed && frame.out !== null ? frame.out : frame.source)
    : frame.out;
  if (!frame.hitDepth && !frame.hitCycle) {
    ctx.memo.set(frame.source, { value: finished, redacted: frame.subRedacted, failed: frame.subFailed, errorCode: frame.subErrorCode, height: frame.maxChildHeight });
  }
  if (ctx.stack.length === 0) return { done: true, value: finished };
  applyChildToParent(ctx.stack[ctx.stack.length - 1], {
    value: finished, redacted: frame.subRedacted, failed: frame.subFailed,
    errorCode: frame.subErrorCode, hitDepth: frame.hitDepth, hitCycle: frame.hitCycle, height: frame.maxChildHeight,
  });
  return { done: false };
}

/** @param {unknown} value @param {any} options @param {any} deps */
function runRedactValueWithStatus(value, options, deps) {
  let profile;
  try { profile = resolveProfile(options.profile, deps.defaultProfile); }
  catch { return { ok: false, value: REDACTION_FAILURE_TEXT, redacted: true, hadFailure: true, errorCode: 'REDACTION_ENGINE_FAILURE' }; }
  const ctx = createWalkContext(profile, options, deps);
  try {
    const rootLeaf = tryLeafValue(value, 0, ctx);
    if (rootLeaf.done) return finishResult(rootLeaf.value, ctx);
    const firstFrame = makeContainerFrame(/** @type {object} */ (value), 0, ctx);
    if (firstFrame === null) return finishResult(REDACTION_FAILURE_TEXT, ctx);
    ctx.activeAncestors.add(value);
    ctx.stack.push(firstFrame);
    while (ctx.stack.length > 0) {
      const frame = ctx.stack[ctx.stack.length - 1];
      if (isFrameDone(frame)) {
        const completed = completeTopFrame(frame, ctx);
        if (completed.done) return finishResult(completed.value, ctx);
        continue;
      }
      stepFrame(frame, ctx);
    }
    return finishResult(value, ctx);
  } catch {
    return { ok: false, value: REDACTION_FAILURE_TEXT, redacted: true, hadFailure: true, errorCode: 'REDACTION_ENGINE_FAILURE' };
  }
}

/** @param {{ pool?: ReturnType<typeof createSecretPool>, marker?: string, profile?: RedactionProfile, extraPatterns?: readonly RegExp[] }} [config] */
export function createSecretRedactor(config = {}) {
  const pool = config.pool ?? createSecretPool();
  const marker = typeof config.marker === 'string' && config.marker ? config.marker : REDACTED_MARKER;
  const defaultProfile = resolveProfile(config.profile, DEFAULT_REDACTION_PROFILE);
  const extraPatterns = Array.isArray(config.extraPatterns) ? config.extraPatterns : [];

  /** @param {readonly string[] | undefined} extraSecrets */
  function resolveActiveVariants(extraSecrets) {
    if (extraSecrets && extraSecrets.length > 0) {
      return [...new Set([...pool.snapshotVariants(), ...extraSecrets.flatMap((s) => deriveSecretVariants(s))])].sort((a, b) => b.length - a.length);
    }
    return pool.snapshotVariants();
  }

  /** @param {unknown} raw @param {{ marker?: string, profile?: RedactionProfile, extraSecrets?: readonly string[] }} [options] */
  function redactText(raw, options = {}) {
    try {
      const profile = resolveProfile(options.profile, defaultProfile);
      const rep = typeof options.marker === 'string' && options.marker ? options.marker : marker;
      let text = String(raw ?? '');
      if (text.length === 0) return { ok: true, text: '', redacted: false, matchCount: 0 };
      let matchCount = 0;
      for (const variant of resolveActiveVariants(options.extraSecrets)) {
        if (!variant || !text.includes(variant)) continue;
        const parts = text.split(variant);
        matchCount += parts.length - 1;
        text = parts.join(rep);
      }
      const protoUrlRe = CREDENTIAL_URL_PATTERNS[0];
      protoUrlRe.lastIndex = 0;
      text = text.replace(protoUrlRe, (full, proto, _user, pass) => {
        if (ALREADY_REDACTED_RE.test(pass)) return full;
        matchCount += 1;
        return `${proto}${rep}@`;
      });
      if (profile === 'memory' || profile === 'audit') {
        const broad = applyBroadSecretRules(text, rep);
        text = broad.text;
        matchCount += broad.hits;
      }
      for (const pattern of SECRET_TOKEN_PATTERNS) {
        pattern.lastIndex = 0;
        text = text.replace(pattern, (match) => { if (isBenignIdentifier(match)) return match; matchCount += 1; return rep; });
      }
      for (const pattern of extraPatterns) {
        if (!(pattern instanceof RegExp)) throw new TypeError('extraPatterns entries must be RegExp instances');
        pattern.lastIndex = 0;
        text = text.replace(pattern, () => { matchCount += 1; return rep; });
      }
      return { ok: true, text, redacted: matchCount > 0, matchCount };
    } catch { return { ok: false, text: REDACTION_FAILURE_TEXT, redacted: true, matchCount: 0, errorCode: 'REDACTION_ENGINE_FAILURE' }; }
  }

  /** @param {unknown} raw @param {{ profile?: RedactionProfile, extraSecrets?: readonly string[] }} [options] */
  const containsSecret = (raw, options = {}) => { const res = redactText(raw, options); return !res.ok || res.redacted; };
  /** @param {{ lookbehindChars?: number, maxHoldChars?: number, profile?: RedactionProfile, marker?: string, extraSecrets?: readonly string[] }} [streamOptions] */
  const createStreamRedactor = (streamOptions = {}) => buildStreamRedactor(streamOptions, { defaultProfile, marker, resolveActiveVariants, redactText });
  /** @param {unknown} value @param {{ profile?: RedactionProfile, marker?: string, maxDepth?: number, maxArrayLength?: number, maxStringLength?: number, maxNodes?: number, extraSecrets?: readonly string[] }} [options] */
  const redactValueWithStatus = (value, options = {}) => runRedactValueWithStatus(value, options, { defaultProfile, marker, redactText, createStreamRedactor });
  /** @param {unknown} value @param {{ profile?: RedactionProfile, marker?: string, maxDepth?: number, maxArrayLength?: number, maxStringLength?: number, maxNodes?: number, extraSecrets?: readonly string[] }} [options] */
  const redactValue = (value, options = {}) => redactValueWithStatus(value, options).value;

  return Object.freeze({
    pool, registerSecret: pool.register, unregisterSecret: pool.unregister, clearSecrets: pool.clear,
    redactText, redactValue, redactValueWithStatus, containsSecret, createStreamRedactor,
  });
}

export const defaultSecretRedactor = createSecretRedactor();
export const registerActiveSecret = defaultSecretRedactor.registerSecret;
export const unregisterActiveSecret = defaultSecretRedactor.unregisterSecret;
export const redactText = defaultSecretRedactor.redactText;
export const redactValue = defaultSecretRedactor.redactValue;
export const redactValueWithStatus = defaultSecretRedactor.redactValueWithStatus;
export const containsSecret = defaultSecretRedactor.containsSecret;
export const createStreamRedactor = defaultSecretRedactor.createStreamRedactor;
