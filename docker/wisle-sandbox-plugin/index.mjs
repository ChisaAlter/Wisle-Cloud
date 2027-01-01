import { execFile } from 'node:child_process';
import { trackPromptPublication } from './prompt-publication.mjs';
import { readRpcHealthInfoSync } from './rpc-manifest.mjs';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import {
  constants as zlibConstants,
  gunzipSync,
  gzipSync,
  zstdCompressSync,
  zstdDecompressSync,
} from 'node:zlib';

const ZSTD_MAGIC = 0xfd2fb528;
const ZSTD_CHECKSUM_OPTS =
  typeof zlibConstants?.ZSTD_c_checksumFlag === 'number'
    ? { params: { [zlibConstants.ZSTD_c_checksumFlag]: 1 } }
    : undefined;

export function resolveSessionCompression() {
  const configured = String(process.env.WISLE_SANDBOX_SESSION_COMPRESSION || '').trim().toLowerCase();
  if (configured === 'none') return 'none';
  if (typeof zstdCompressSync === 'function' && typeof zstdDecompressSync === 'function') {
    return 'zstd';
  }
  return 'none';
}

export function encodeSessionDiskBuffer(jsonlBuffer, compression = resolveSessionCompression()) {
  const buf = Buffer.isBuffer(jsonlBuffer) ? jsonlBuffer : Buffer.from(String(jsonlBuffer || ''), 'utf8');
  if (compression !== 'zstd' || typeof zstdCompressSync !== 'function') {
    return buf;
  }
  const text = buf.toString('utf8');
  const firstNl = text.indexOf('\n');
  if (firstNl < 0 || firstNl === text.length - 1) {
    return zstdCompressSync(buf, ZSTD_CHECKSUM_OPTS);
  }
  const headerFrame = zstdCompressSync(Buffer.from(text.slice(0, firstNl + 1), 'utf8'), ZSTD_CHECKSUM_OPTS);
  const bodySlice = text.slice(firstNl + 1);
  if (!bodySlice) return headerFrame;
  const bodyFrame = zstdCompressSync(Buffer.from(bodySlice, 'utf8'), ZSTD_CHECKSUM_OPTS);
  return Buffer.concat([headerFrame, bodyFrame]);
}

export function decodeSessionDiskText(rawBytes) {
  if (!Buffer.isBuffer(rawBytes)) return String(rawBytes || '');
  if (rawBytes.length >= 4 && rawBytes.readUInt32LE(0) === ZSTD_MAGIC) {
    if (typeof zstdDecompressSync !== 'function') {
      throw new SandboxPluginError(500, 'ZSTD_UNAVAILABLE', 'Node runtime does not support zstdDecompressSync');
    }
    return zstdDecompressSync(rawBytes).toString('utf8');
  }
  return rawBytes.toString('utf8');
}

const execFileAsync = promisify(execFile);
const MAX_BODY_BYTES = 256 * 1024;
const MAX_MATERIALIZE_BODY_BYTES = 64 * 1024 * 1024;
const MAX_ATTACHMENT_COUNT = 128;
const MAX_SINGLE_ATTACHMENT_BYTES = 16 * 1024 * 1024;
const MAX_TOTAL_ATTACHMENT_BYTES = 64 * 1024 * 1024;
const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ATTACHMENT_ID_SHA_RE = /^sha256:([a-f0-9]{64})$/i;
const DIGEST_INPUT_RE = /^(?:sha256:)?([0-9a-fA-F]{64})$/;

const STAGING_ROOT_DIR = '.wisle-staging';
const RECEIPTS_ROOT_DIR = '.wisle-receipts';
const FROZEN_ROOT_DIR = '.wisle-frozen';
const ACTIVE_ROOT_DIR = '.wisle-active';
const BOT_STAGING_ROOT_DIR = '.wisle-bot-staging';
const BOT_RECEIPTS_ROOT_DIR = '.wisle-bot-receipts';
const BOT_FENCES_ROOT_DIR = '.wisle-bot-fences';
const WAKE_CLAIMS_ROOT_DIR = '.wisle-wake-claims';
const WORKSPACE_META_ROOT_DIR = '.wisle-workspace-meta';

const SAFE_WORKSPACE_SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
/** Linear-time strict Base64 check (the old nested-quantifier regex overflowed the V8 regexp stack for > ~4.2M chars). */
function isStrictBase64(value) {
  const len = value.length;
  if (len === 0 || len % 4 !== 0) return false;
  let end = len;
  if (value.charCodeAt(end - 1) === 61) end -= 1;
  if (end > 0 && value.charCodeAt(end - 1) === 61) end -= 1;
  for (let i = 0; i < end; i += 1) {
    const c = value.charCodeAt(i);
    if (!((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47)) return false;
  }
  return true;
}
const MAX_WORKSPACE_FILES = 5000;
const MAX_WORKSPACE_SINGLE_FILE_BYTES = 8 * 1024 * 1024;
const MAX_WORKSPACE_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_WORKSPACE_ARCHIVE_BYTES = 32 * 1024 * 1024;
const MAX_WORKSPACE_GUNZIP_BYTES = 48 * 1024 * 1024;

export const DEFAULT_WORKSPACE_EXCLUDED_RULES = Object.freeze([
  '.git',
  'node_modules',
  '.pnpm-store',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  'target',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.turbo',
  '.cache',
  'coverage',
  '.DS_Store',
  'Thumbs.db',
  // Local secret env files never travel to / from the cloud sandbox (pattern entries are contract-informational;
  // matching is done by `isSecretEnvFileName`).
  '.env',
  '.env.*',
]);
const DEFAULT_WORKSPACE_EXCLUDED_SET = new Set(DEFAULT_WORKSPACE_EXCLUDED_RULES);
const SECRET_ENV_FILE_EXEMPT_NAMES = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist']);

/** `.env` and `.env.*` (e.g. `.env.local`, `.env.production`) are secrets; `.env.example|sample|template|dist` are safe templates. */
export function isSecretEnvFileName(name) {
  if (typeof name !== 'string') return false;
  if (name === '.env') return true;
  return name.startsWith('.env.') && !SECRET_ENV_FILE_EXEMPT_NAMES.has(name);
}

const FORBIDDEN_BOT_FILE_BASENAMES = new Set(['bot.json', 'AGENTS.md', 'CLAUDE.md']);
const ALLOWED_TOP_LEVEL_BOT_FILES = new Set([
  'SOUL.md',
  'NOTES.md',
  'CREW.md',
  'plan.md',
  'avatar.png',
]);

function isAllowedWhaleExportRelPath(relPath) {
  const parts = relPath.split('/').filter(Boolean);
  if (parts.length === 0 || parts.some((seg) => seg === '.' || seg === '..' || seg.startsWith('.'))) {
    return false;
  }
  const leaf = parts[parts.length - 1];
  if (
    parts[0] === 'bot-credentials' ||
    FORBIDDEN_BOT_FILE_BASENAMES.has(leaf) ||
    leaf.endsWith('.db') ||
    leaf.endsWith('.db-wal') ||
    leaf.endsWith('.db-shm') ||
    leaf.includes('.tmp.')
  ) {
    return false;
  }
  if (parts.length === 1) {
    return ALLOWED_TOP_LEVEL_BOT_FILES.has(parts[0]);
  }
  if (parts[0] === 'skills') {
    return parts.length === 3 && parts[2] === 'SKILL.md';
  }
  if (parts[0] === 'memory') {
    if (parts.length === 2) return parts[1].endsWith('.md');
    if (parts.length === 3 && parts[1] === 'journal') return parts[2].endsWith('.md');
    return false;
  }
  if (parts[0] === 'reports') {
    return parts.length >= 2;
  }
  if (parts[0] === 'decisions') {
    return parts.length === 2 && parts[1].endsWith('.tsv');
  }
  return false;
}

export const SANDBOX_INTERNAL_TOKEN_HEADER = 'x-wisle-internal-token';
export const SANDBOX_SPACE_ID_HEADER = 'x-wisle-space-id';

class SandboxPluginError extends Error {
  constructor(status, code, message, extra = {}) {
    super(message);
    this.name = 'SandboxPluginError';
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

function readVendorModule(vendorDir, relPath) {
  return pathToFileURL(join(vendorDir, relPath)).href;
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(payload);
}

export async function readNodeRequestJson(req, maxBytes = MAX_BODY_BYTES) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new SandboxPluginError(413, 'PAYLOAD_TOO_LARGE', 'Request body too large');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new SandboxPluginError(400, 'INVALID_JSON', 'Invalid JSON body');
  }
}

function timingSafeEqualString(a, b) {
  const strA = typeof a === 'string' ? a : '';
  const strB = typeof b === 'string' ? b : '';
  const bufA = Buffer.from(strA, 'utf8');
  const bufB = Buffer.from(strB, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Enforce trusted internal authentication on all `/_wisle/*` management routes.
 * Default fail-closed: rejects unless `WISLE_SANDBOX_INTERNAL_TOKEN` is configured
 * and matches `x-wisle-internal-token` via `timingSafeEqual` (or explicit opt-out
 * `WISLE_ALLOW_INSECURE_INTERNAL_AUTH=1` for legacy local development only).
 */
export function verifySandboxInternalAuth(req, options = {}) {
  const configuredToken = String(options.internalToken ?? '').trim();
  const configuredSpaceId = String(options.spaceId ?? '').trim();
  const allowInsecure = Boolean(options.allowInsecure);

  if (!configuredToken) {
    if (!allowInsecure) {
      return {
        ok: false,
        status: 401,
        code: 'INTERNAL_AUTH_REQUIRED',
        error: 'Sandbox internal authentication token is not configured (fail closed)',
      };
    }
  } else {
    const rawHeader = req.headers?.[SANDBOX_INTERNAL_TOKEN_HEADER];
    const providedToken = Array.isArray(rawHeader)
      ? String(rawHeader[0] || '').trim()
      : String(rawHeader || '').trim();
    if (!providedToken || !timingSafeEqualString(providedToken, configuredToken)) {
      return {
        ok: false,
        status: 401,
        code: 'INTERNAL_AUTH_REQUIRED',
        error: 'Missing or invalid x-wisle-internal-token',
      };
    }
  }

  const rawSpaceHeader = req.headers?.[SANDBOX_SPACE_ID_HEADER];
  const headerSpaceId = Array.isArray(rawSpaceHeader)
    ? String(rawSpaceHeader[0] || '').trim()
    : String(rawSpaceHeader || '').trim();
  if (configuredSpaceId) {
    if (!headerSpaceId || !timingSafeEqualString(headerSpaceId, configuredSpaceId)) {
      return {
        ok: false,
        status: 403,
        code: 'SPACE_ID_MISMATCH',
        error: 'Missing or mismatched x-wisle-space-id',
      };
    }
  }

  return { ok: true, headerSpaceId };
}

function containWorkspaceCwd(workspaceRoot, rawCwd) {
  mkdirSync(workspaceRoot, { recursive: true });
  const rootReal = realpathSync(workspaceRoot);
  const candidate = typeof rawCwd === 'string' && rawCwd.trim()
    ? resolve(rootReal, rawCwd.trim())
    : rootReal;
  const targetPath = existsSync(candidate) ? realpathSync(candidate) : candidate;
  const prefix = rootReal.endsWith(sep) ? rootReal : `${rootReal}${sep}`;
  if (targetPath !== rootReal && !targetPath.startsWith(prefix)) {
    throw new Error('Git cwd escapes Space workspace');
  }
  return targetPath;
}

export function encodeSegment(raw) {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error('Session path segment must be non-empty');
  }
  if (raw === '.') return '~002E';
  if (raw === '..') return '~002E~002E';
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    const ch = String.fromCharCode(code);
    out += (ch !== '~' && /^[A-Za-z0-9._-]$/.test(ch))
      ? ch
      : `~${code.toString(16).toUpperCase().padStart(4, '0')}`;
  }
  return out;
}

export function projectKey(cwd) {
  if (typeof cwd !== 'string' || cwd.length === 0) {
    throw new Error('Project cwd must be non-empty');
  }
  let readable = '';
  let sepRun = false;
  for (let i = 0; i < cwd.length; i += 1) {
    const code = cwd.charCodeAt(i);
    const ch = String.fromCharCode(code);
    if (ch === '/' || ch === '\\' || ch === ':') {
      if (!sepRun) readable += '-';
      sepRun = true;
    } else if (ch !== '~' && /^[A-Za-z0-9._-]$/.test(ch)) {
      readable += ch;
      sepRun = false;
    } else {
      readable += `~${code.toString(16).toUpperCase().padStart(4, '0')}`;
      sepRun = false;
    }
  }
  const slug = readable.replace(/^-+/, '') || 'root';
  return `--${slug.slice(0, 251)}--`;
}

function isRelativeInside(rootDir, targetPath) {
  const rel = relative(resolve(rootDir), resolve(targetPath));
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function lstatIfExists(targetPath) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (err && typeof err === 'object' && err.code === 'ENOENT') return null;
    throw err;
  }
}

function assertNoSymlinkUnder(rootDir, targetPath) {
  const absRoot = resolve(rootDir);
  const absTarget = resolve(targetPath);
  if (!isRelativeInside(absRoot, absTarget)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Materialization path escapes dshHome: ${targetPath}`);
  }
  const rootStat = lstatIfExists(absRoot);
  if (rootStat?.isSymbolicLink()) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Symlink forbidden at dshHome root: ${absRoot}`);
  }
  const rootReal = rootStat ? realpathSync(absRoot) : null;
  const segments = relative(absRoot, absTarget).split(sep).filter(Boolean);
  let cursor = absRoot;
  for (const segment of segments) {
    cursor = join(cursor, segment);
    const st = lstatIfExists(cursor);
    if (!st) break;
    if (st.isSymbolicLink()) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Symlink forbidden at path segment: ${cursor}`);
    }
    if (rootReal && !isRelativeInside(rootReal, realpathSync(cursor))) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Realpath escapes dshHome: ${cursor}`);
    }
  }
  return absTarget;
}

function atomicWriteFile(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${randomUUID()}`;
  try {
    writeFileSync(tmpPath, data, { mode: 0o600, flush: true });
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Ignore temp cleanup failure
    }
    throw err;
  }
}

// Keep the verified input intact until the activation receipt is durable.
// Retrying after a crash or failed observation reads exactly the same bytes.
function publishStagedFile(srcPath, destPath) {
  atomicWriteFile(destPath, readFileSync(srcPath));
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256EqualHex(a, b) {
  const normA = String(a || '').trim().toLowerCase();
  const normB = String(b || '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) return false;
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
}

function normalizeDigest(raw, label = 'rootDigest') {
  if (raw === undefined || raw === null || raw === '') return '';
  if (typeof raw !== 'string') {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `${label} must be a string`);
  }
  const trimmed = raw.trim();
  const match = DIGEST_INPUT_RE.exec(trimmed);
  if (!match) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Invalid ${label}: expected 64-char sha256 hex`);
  }
  return match[1].toLowerCase();
}

function assertSafeId(raw, label) {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!SAFE_ID_RE.test(value)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Valid ${label} is required`);
  }
  return value;
}

function readJsonFileIfExists(filePath) {
  if (!existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function validateSafeBotHomeRel(dshHome, botHomeRel, { createDir = true } = {}) {
  const raw = String(botHomeRel || '').trim();
  if (!raw || raw.includes('\0') || isAbsolute(raw) || /^[A-Za-z]:[\\/]/.test(raw)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'botHomeRel must be a safe relative path under data/bots/');
  }
  const normalizedParts = raw.replace(/\\/g, '/').split('/').filter(Boolean);
  if (
    normalizedParts.length < 3 ||
    normalizedParts[0] !== 'data' ||
    normalizedParts[1] !== 'bots' ||
    normalizedParts.some((seg) => seg === '.' || seg === '..')
  ) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'botHomeRel must stay within data/bots/<folder>');
  }
  const botsRoot = assertNoSymlinkUnder(dshHome, join(dshHome, 'data', 'bots'));
  const target = assertNoSymlinkUnder(dshHome, join(dshHome, ...normalizedParts));
  if (!isRelativeInside(botsRoot, target) || resolve(target) === resolve(botsRoot)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'botHomeRel escapes data/bots/');
  }
  if (createDir) {
    mkdirSync(target, { recursive: true });
  }
  return {
    normalizedRel: normalizedParts.join('/'),
    targetDir: target,
  };
}

function resolveSafeBotHome(dshHome, botHomeRel) {
  return validateSafeBotHomeRel(dshHome, botHomeRel, { createDir: true }).targetDir;
}

function resolveSessionCwd(dshHome, workspaceRoot, body) {
  if (typeof body?.botHomeRel === 'string' && body.botHomeRel.trim()) {
    return resolveSafeBotHome(dshHome, body.botHomeRel);
  }
  let resolvedCwd = resolve(workspaceRoot);
  if (typeof body?.cwd === 'string' && body.cwd.trim()) {
    const rawCwd = body.cwd.trim();
    const isForeignWindowsPathOnPosix =
      sep === '/' && (/^[A-Za-z]:[\\/]/.test(rawCwd) || rawCwd.includes('\\'));
    if (!rawCwd.includes('\0') && !isForeignWindowsPathOnPosix) {
      const candidate = isAbsolute(rawCwd) ? resolve(rawCwd) : resolve(workspaceRoot, rawCwd);
      if (isRelativeInside(dshHome, candidate)) {
        resolvedCwd = assertNoSymlinkUnder(dshHome, candidate);
        mkdirSync(resolvedCwd, { recursive: true });
      }
    }
  }
  return resolvedCwd;
}

function isExcludedWorkspaceSegment(segment, extraExcludedSet = null) {
  return (
    segment.startsWith('.wisle-') ||
    isSecretEnvFileName(segment) ||
    DEFAULT_WORKSPACE_EXCLUDED_SET.has(segment) ||
    Boolean(extraExcludedSet && extraExcludedSet.has(segment))
  );
}

function assertSafeWorkspaceSlug(raw) {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!SAFE_WORKSPACE_SLUG_RE.test(trimmed) || trimmed.includes('..')) {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      `Invalid workspaceSlug: ${String(raw)}`,
    );
  }
  return trimmed;
}

function assertSafeWorkspaceRelPath(raw, extraExcludedSet = null) {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Workspace file relPath must be a non-empty string');
  }
  if (
    raw.includes('\0') ||
    raw.includes('\\') ||
    raw.startsWith('/') ||
    raw.endsWith('/') ||
    /^[A-Za-z]:/.test(raw)
  ) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Unsafe workspace relPath: ${raw}`);
  }
  const segments = raw.split('/');
  if (segments.length === 0) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Invalid workspace relPath: ${raw}`);
  }
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Path traversal forbidden in workspace relPath: ${raw}`);
    }
    if (isExcludedWorkspaceSegment(seg, extraExcludedSet)) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Excluded path segment forbidden in workspace relPath: ${raw}`);
    }
  }
  return raw;
}

function compareWorkspaceEntriesAscii(a, b) {
  return a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0;
}

export function computeWorkspaceDigest(entries) {
  const sorted = [...entries].sort(compareWorkspaceEntriesAscii);
  const canonical = sorted.map((e) => ({
    relPath: e.relPath,
    sha256: e.sha256,
    bytes: e.bytes,
    mode: e.mode,
  }));
  return sha256Hex(Buffer.from(JSON.stringify(canonical), 'utf8'));
}

function decodeStrictWorkspaceBase64(raw, label, maxBytes) {
  if (typeof raw !== 'string') {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `${label} must be a base64 string`);
  }
  const cleaned = raw.trim();
  // Reject oversized payloads by length BEFORE scanning/decoding (413, not a misleading 400).
  if (cleaned.length > Math.ceil(maxBytes / 3) * 4 + 4) {
    throw new SandboxPluginError(
      413,
      'WORKSPACE_SYNC_TOO_LARGE',
      `${label} exceeds size limit (${maxBytes} bytes)`,
    );
  }
  if (!isStrictBase64(cleaned)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `${label} is not valid strict base64`);
  }
  const buf = Buffer.from(cleaned, 'base64');
  if (buf.byteLength > maxBytes) {
    throw new SandboxPluginError(
      413,
      'WORKSPACE_SYNC_TOO_LARGE',
      `${label} exceeds size limit (${maxBytes} bytes)`,
    );
  }
  return buf;
}

export function verifyAndDecodeWorkspaceSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'workspaceSnapshot must be a JSON object');
  }
  if (snapshot.specVersion !== 1) {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      `Unsupported workspaceSnapshot.specVersion: ${String(snapshot.specVersion)}`,
    );
  }
  if (snapshot.codec !== 'gzip') {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      `Unsupported workspaceSnapshot.codec: ${String(snapshot.codec)}`,
    );
  }
  const projectName = typeof snapshot.projectName === 'string' ? snapshot.projectName.trim() : '';
  if (!projectName || projectName.length > 200 || projectName.includes('\0')) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'workspaceSnapshot.projectName is invalid');
  }
  const workspaceSlug = assertSafeWorkspaceSlug(snapshot.workspaceSlug);
  if (!Array.isArray(snapshot.excludedRules)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'workspaceSnapshot.excludedRules must be an array');
  }
  const extraExcludedSet = new Set(
    snapshot.excludedRules.filter((r) => typeof r === 'string' && r.trim().length > 0),
  );
  if (
    typeof snapshot.fileCount !== 'number' ||
    !Number.isInteger(snapshot.fileCount) ||
    snapshot.fileCount < 0 ||
    snapshot.fileCount > MAX_WORKSPACE_FILES
  ) {
    throw new SandboxPluginError(
      snapshot.fileCount > MAX_WORKSPACE_FILES ? 413 : 400,
      snapshot.fileCount > MAX_WORKSPACE_FILES ? 'WORKSPACE_SYNC_TOO_LARGE' : 'VALIDATION_ERROR',
      `Invalid workspaceSnapshot.fileCount: ${String(snapshot.fileCount)}`,
    );
  }
  if (
    typeof snapshot.totalBytes !== 'number' ||
    !Number.isInteger(snapshot.totalBytes) ||
    snapshot.totalBytes < 0 ||
    snapshot.totalBytes > MAX_WORKSPACE_TOTAL_BYTES
  ) {
    throw new SandboxPluginError(
      snapshot.totalBytes > MAX_WORKSPACE_TOTAL_BYTES ? 413 : 400,
      snapshot.totalBytes > MAX_WORKSPACE_TOTAL_BYTES ? 'WORKSPACE_SYNC_TOO_LARGE' : 'VALIDATION_ERROR',
      `Invalid workspaceSnapshot.totalBytes: ${String(snapshot.totalBytes)}`,
    );
  }
  const expectedWorkspaceDigest = normalizeDigest(snapshot.workspaceDigest, 'workspaceDigest');
  const expectedArchiveSha256 = normalizeDigest(snapshot.archiveSha256, 'archiveSha256');
  if (!expectedWorkspaceDigest || !expectedArchiveSha256) {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      'workspaceSnapshot requires workspaceDigest and archiveSha256',
    );
  }
  if (typeof snapshot.archiveBase64 !== 'string' || !snapshot.archiveBase64.trim()) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'workspaceSnapshot.archiveBase64 is required');
  }

  const gzipBuf = decodeStrictWorkspaceBase64(
    snapshot.archiveBase64,
    'workspaceSnapshot.archiveBase64',
    MAX_WORKSPACE_ARCHIVE_BYTES,
  );
  const actualArchiveSha = sha256Hex(gzipBuf);
  if (!sha256EqualHex(actualArchiveSha, expectedArchiveSha256)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `workspaceSnapshot archiveSha256 mismatch: expected ${expectedArchiveSha256}, got ${actualArchiveSha}`,
    );
  }

  let rawJsonBuf;
  try {
    rawJsonBuf = gunzipSync(gzipBuf, { maxOutputLength: MAX_WORKSPACE_GUNZIP_BYTES });
  } catch (err) {
    if (err && typeof err === 'object' && err.code === 'ERR_BUFFER_TOO_LARGE') {
      throw new SandboxPluginError(
        413,
        'WORKSPACE_SYNC_TOO_LARGE',
        'Decompressed workspaceSnapshot archive exceeds size limit',
      );
    }
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Failed to decompress workspaceSnapshot archive: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let archiveObj;
  try {
    archiveObj = JSON.parse(rawJsonBuf.toString('utf8'));
  } catch {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Decompressed workspaceSnapshot is not valid JSON');
  }
  if (!archiveObj || typeof archiveObj !== 'object' || !Array.isArray(archiveObj.entries)) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'workspaceSnapshot archive missing entries array');
  }
  if (archiveObj.entries.length > MAX_WORKSPACE_FILES) {
    throw new SandboxPluginError(
      413,
      'WORKSPACE_SYNC_TOO_LARGE',
      `workspaceSnapshot entry count ${archiveObj.entries.length} exceeds limit (${MAX_WORKSPACE_FILES})`,
    );
  }
  if (archiveObj.entries.length !== snapshot.fileCount) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `workspaceSnapshot fileCount mismatch: expected ${snapshot.fileCount}, got ${archiveObj.entries.length}`,
    );
  }

  const seenPaths = new Set();
  const decodedFiles = [];
  let sumBytes = 0;
  let prevRelPath = null;

  for (let i = 0; i < archiveObj.entries.length; i += 1) {
    const entry = archiveObj.entries[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Invalid workspace entry at index ${i}`);
    }
    const relPath = assertSafeWorkspaceRelPath(entry.relPath, extraExcludedSet);
    if (seenPaths.has(relPath)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Duplicate workspace entry relPath: ${relPath}`);
    }
    if (prevRelPath !== null && prevRelPath > relPath) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `workspaceSnapshot entries must be sorted strictly ASCII ascending (${prevRelPath} > ${relPath})`,
      );
    }
    prevRelPath = relPath;
    seenPaths.add(relPath);

    const mode = entry.mode;
    if (mode !== 0o644 && mode !== 0o755) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Invalid workspace file mode for ${relPath}: ${String(mode)}`);
    }
    const expectedEntrySha = normalizeDigest(entry.sha256, `entries[${relPath}].sha256`);
    if (!expectedEntrySha) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Missing sha256 for workspace file ${relPath}`);
    }
    if (
      typeof entry.bytes !== 'number' ||
      !Number.isInteger(entry.bytes) ||
      entry.bytes < 0 ||
      entry.bytes > MAX_WORKSPACE_SINGLE_FILE_BYTES
    ) {
      throw new SandboxPluginError(
        entry.bytes > MAX_WORKSPACE_SINGLE_FILE_BYTES ? 413 : 422,
        entry.bytes > MAX_WORKSPACE_SINGLE_FILE_BYTES ? 'WORKSPACE_SYNC_TOO_LARGE' : 'VERIFICATION_FAILED',
        `Invalid byte length for workspace file ${relPath}`,
      );
    }
    const buf = decodeStrictWorkspaceBase64(
      entry.contentBase64,
      `entries[${relPath}].contentBase64`,
      MAX_WORKSPACE_SINGLE_FILE_BYTES,
    );
    if (buf.byteLength !== entry.bytes) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Workspace file ${relPath} byte length mismatch: expected ${entry.bytes}, got ${buf.byteLength}`,
      );
    }
    const actualEntrySha = sha256Hex(buf);
    if (!sha256EqualHex(actualEntrySha, expectedEntrySha)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Workspace file ${relPath} SHA-256 mismatch: expected ${expectedEntrySha}, got ${actualEntrySha}`,
      );
    }
    sumBytes += buf.byteLength;
    if (sumBytes > MAX_WORKSPACE_TOTAL_BYTES) {
      throw new SandboxPluginError(
        413,
        'WORKSPACE_SYNC_TOO_LARGE',
        `Workspace total bytes exceed limit (${MAX_WORKSPACE_TOTAL_BYTES})`,
      );
    }
    decodedFiles.push({
      relPath,
      sha256: expectedEntrySha,
      bytes: buf.byteLength,
      mode,
      buffer: buf,
    });
  }

  if (sumBytes !== snapshot.totalBytes) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `workspaceSnapshot totalBytes mismatch: expected ${snapshot.totalBytes}, got ${sumBytes}`,
    );
  }

  const actualWorkspaceDigest = computeWorkspaceDigest(decodedFiles);
  if (!sha256EqualHex(actualWorkspaceDigest, expectedWorkspaceDigest)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `workspaceSnapshot workspaceDigest mismatch: expected ${expectedWorkspaceDigest}, got ${actualWorkspaceDigest}`,
    );
  }

  return {
    projectName,
    workspaceSlug,
    excludedRules: [...DEFAULT_WORKSPACE_EXCLUDED_RULES],
    workspaceDigest: expectedWorkspaceDigest,
    fileCount: decodedFiles.length,
    totalBytes: sumBytes,
    files: decodedFiles,
  };
}

function verifyWorkspaceFilesOnDisk(rootDir, manifestWorkspace) {
  const files = Array.isArray(manifestWorkspace?.files) ? manifestWorkspace.files : [];
  const verifiedEntries = [];
  for (const item of files) {
    const relPath = assertSafeWorkspaceRelPath(item.relPath);
    const fullPath = assertNoSymlinkUnder(rootDir, join(rootDir, ...relPath.split('/')));
    if (!existsSync(fullPath)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Workspace file missing on disk: ${relPath}`,
      );
    }
    const bytes = readFileSync(fullPath);
    const actualSha = sha256Hex(bytes);
    if (bytes.byteLength !== item.bytes || !sha256EqualHex(actualSha, item.sha256)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Workspace file ${relPath} failed readback SHA-256 verification`,
      );
    }
    verifiedEntries.push({
      relPath,
      sha256: item.sha256,
      bytes: item.bytes,
      mode: item.mode,
    });
  }
  const recomputedDigest = computeWorkspaceDigest(verifiedEntries);
  if (!sha256EqualHex(recomputedDigest, manifestWorkspace.workspaceDigest)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Workspace disk readback digest mismatch: expected ${manifestWorkspace.workspaceDigest}, got ${recomputedDigest}`,
    );
  }
  return {
    verified: true,
    workspaceDigest: recomputedDigest,
    fileCount: verifiedEntries.length,
  };
}

function removeStaleLiveWorkspaceFiles(targetDir, currentDir, keepRelPathSet, relPrefix = '') {
  if (!existsSync(currentDir)) return;
  const entries = readdirSync(currentDir, { withFileTypes: true });
  for (const dirent of entries) {
    if (isExcludedWorkspaceSegment(dirent.name) || dirent.isSymbolicLink()) {
      continue;
    }
    const childPath = join(currentDir, dirent.name);
    const childRel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
    if (dirent.isDirectory()) {
      removeStaleLiveWorkspaceFiles(targetDir, childPath, keepRelPathSet, childRel);
      try {
        if (readdirSync(childPath).length === 0) {
          rmdirSync(childPath);
        }
      } catch {
        // Non-empty or already gone
      }
    } else if (dirent.isFile() && !keepRelPathSet.has(childRel)) {
      assertNoSymlinkUnder(targetDir, childPath);
      rmSync(childPath, { force: true });
    }
  }
}

function writeWorkspaceProjectMeta(dshHome, workspaceMeta) {
  const safeSlug = assertSafeWorkspaceSlug(workspaceMeta.workspaceSlug);
  const metaPath = assertNoSymlinkUnder(
    dshHome,
    join(dshHome, WORKSPACE_META_ROOT_DIR, `${safeSlug}.json`),
  );
  atomicWriteFile(
    metaPath,
    JSON.stringify(
      {
        specVersion: 1,
        projectName: workspaceMeta.projectName,
        workspaceSlug: safeSlug,
        workspaceDigest: workspaceMeta.workspaceDigest,
        fileCount: workspaceMeta.fileCount,
        updatedAtMs: Date.now(),
      },
      null,
      2,
    ),
  );
}

function promoteStagedWorkspaceToLive(dshHome, workspaceRoot, stagingWorkspaceDir, manifestWorkspace) {
  const safeSlug = assertSafeWorkspaceSlug(manifestWorkspace.workspaceSlug);
  const projectsRoot = assertNoSymlinkUnder(dshHome, join(workspaceRoot, 'projects'));
  mkdirSync(projectsRoot, { recursive: true });
  const targetDir = assertNoSymlinkUnder(dshHome, join(projectsRoot, safeSlug));
  assertNoSymlinkUnder(workspaceRoot, targetDir);
  mkdirSync(targetDir, { recursive: true });

  const files = Array.isArray(manifestWorkspace.files) ? manifestWorkspace.files : [];
  const keepRelPathSet = new Set();
  for (const item of files) {
    const relPath = assertSafeWorkspaceRelPath(item.relPath);
    keepRelPathSet.add(relPath);
    const srcPath = assertNoSymlinkUnder(stagingWorkspaceDir, join(stagingWorkspaceDir, ...relPath.split('/')));
    const destPath = assertNoSymlinkUnder(targetDir, join(targetDir, ...relPath.split('/')));
    publishStagedFile(srcPath, destPath);
    if (process.platform !== 'win32' && (item.mode === 0o755 || item.mode === 0o644)) {
      try {
        chmodSync(destPath, item.mode);
      } catch {
        // Best-effort POSIX permission sync
      }
    }
  }

  removeStaleLiveWorkspaceFiles(targetDir, targetDir, keepRelPathSet);
  verifyWorkspaceFilesOnDisk(targetDir, manifestWorkspace);
  writeWorkspaceProjectMeta(dshHome, manifestWorkspace);
  return targetDir;
}

function isProjectWorkspaceDir(workspaceRoot, rawCwd) {
  if (typeof rawCwd !== 'string' || !rawCwd.trim() || rawCwd.includes('\0')) {
    return { valid: false };
  }
  const resolvedCwd = resolve(rawCwd.trim());
  const projectsRoot = resolve(workspaceRoot, 'projects');
  if (!existsSync(projectsRoot) || !existsSync(resolvedCwd)) {
    return { valid: false };
  }
  const cwdLstat = lstatIfExists(resolvedCwd);
  if (!cwdLstat || cwdLstat.isSymbolicLink() || !cwdLstat.isDirectory()) {
    return { valid: false };
  }
  const projectsReal = realpathSync(projectsRoot);
  const cwdReal = realpathSync(resolvedCwd);
  if (!isRelativeInside(projectsReal, cwdReal) || cwdReal === projectsReal) {
    return { valid: false };
  }
  const rel = relative(projectsReal, cwdReal);
  if (!rel || rel.includes(sep) || !SAFE_WORKSPACE_SLUG_RE.test(rel) || rel.includes('..')) {
    return { valid: false };
  }
  return { valid: true, slug: rel, resolvedCwd: cwdReal };
}

// The project manifest is written after verifying the promoted tree. Native
// Harness and the embedded runner use the same identity, including on replay.
export function publishedProject(dshHome, cwd) {
  const project = isProjectWorkspaceDir(join(dshHome, 'workspace'), cwd);
  if (!project.valid) return null;
  const metadata = readJsonFileIfExists(assertNoSymlinkUnder(
    dshHome, join(dshHome, WORKSPACE_META_ROOT_DIR, project.slug + '.json'),
  ));
  if (!metadata) return null;
  if (metadata.workspaceSlug !== project.slug || metadata.specVersion !== 1) {
    throw new SandboxPluginError(409, 'VERIFICATION_FAILED', 'Workspace metadata mismatch');
  }
  return { path: project.resolvedCwd, title: metadata.projectName || project.slug };
}

export async function publishProjectSession(registry, dshHome, receipt) {
  if (receipt.staged || !receipt.workspaceSynced) return receipt;
  const project = publishedProject(dshHome, receipt.cwd);
  if (!project || !registry?.resolveByPath || !registry.create) {
    throw new SandboxPluginError(503, 'WORKSPACE_UNAVAILABLE', 'Cannot publish the verified workspace');
  }
  const entry = await registry.resolveByPath(project.path) ?? await registry.create(project.path);
  if (!entry.sessionIds.includes(receipt.rawSessionId)) await entry.attachSession(receipt.rawSessionId);
  if (!entry.sessionIds.includes(receipt.rawSessionId) || !entry.id) {
    throw new SandboxPluginError(409, 'VERIFICATION_FAILED', 'Workspace could not adopt the activated session');
  }
  // Registry membership is authoritative. A path or a staging id is not
  // enough to reconstruct it from native session/list after a restart.
  return { ...receipt, workspaceId: entry.id };
}

export function packWorkspaceDirectory(targetDir, { projectName, workspaceSlug }) {
  const safeSlug = assertSafeWorkspaceSlug(workspaceSlug);
  const cleanProjectName =
    typeof projectName === 'string' && projectName.trim() ? projectName.trim().slice(0, 200) : safeSlug;
  const absRoot = resolve(targetDir);
  const rootStat = lstatIfExists(absRoot);
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Workspace directory unavailable: ${targetDir}`);
  }
  const rootReal = realpathSync(absRoot);

  const entries = [];
  let totalBytes = 0;

  const walk = (currentDir, relPrefix) => {
    const dirents = readdirSync(currentDir, { withFileTypes: true });
    dirents.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const dirent of dirents) {
      if (isExcludedWorkspaceSegment(dirent.name) || dirent.isSymbolicLink()) {
        continue;
      }
      const fullPath = join(currentDir, dirent.name);
      const st = lstatIfExists(fullPath);
      if (!st || st.isSymbolicLink()) continue;
      if (!isRelativeInside(rootReal, realpathSync(fullPath))) continue;
      const relPath = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (st.isDirectory()) {
        walk(fullPath, relPath);
      } else if (st.isFile()) {
        assertSafeWorkspaceRelPath(relPath);
        if (entries.length >= MAX_WORKSPACE_FILES) {
          throw new SandboxPluginError(
            413,
            'WORKSPACE_SYNC_TOO_LARGE',
            `Workspace file count exceeds limit (${MAX_WORKSPACE_FILES})`,
          );
        }
        if (st.size > MAX_WORKSPACE_SINGLE_FILE_BYTES) {
          throw new SandboxPluginError(
            413,
            'WORKSPACE_SYNC_TOO_LARGE',
            `Workspace file ${relPath} exceeds single-file limit (${MAX_WORKSPACE_SINGLE_FILE_BYTES} bytes)`,
          );
        }
        const bytesBuf = readFileSync(fullPath);
        if (bytesBuf.byteLength > MAX_WORKSPACE_SINGLE_FILE_BYTES) {
          throw new SandboxPluginError(
            413,
            'WORKSPACE_SYNC_TOO_LARGE',
            `Workspace file ${relPath} exceeds single-file limit`,
          );
        }
        totalBytes += bytesBuf.byteLength;
        if (totalBytes > MAX_WORKSPACE_TOTAL_BYTES) {
          throw new SandboxPluginError(
            413,
            'WORKSPACE_SYNC_TOO_LARGE',
            `Workspace total bytes exceed limit (${MAX_WORKSPACE_TOTAL_BYTES} bytes)`,
          );
        }
        entries.push({
          relPath,
          sha256: sha256Hex(bytesBuf),
          bytes: bytesBuf.byteLength,
          mode: (st.mode & 0o111) ? 0o755 : 0o644,
          contentBase64: bytesBuf.toString('base64'),
        });
      }
    }
  };

  walk(rootReal, '');
  entries.sort(compareWorkspaceEntriesAscii);
  const workspaceDigest = computeWorkspaceDigest(entries);
  const archivePayloadBuf = Buffer.from(JSON.stringify({ entries }), 'utf8');
  const gzipBuf = gzipSync(archivePayloadBuf);
  if (gzipBuf.byteLength > MAX_WORKSPACE_ARCHIVE_BYTES) {
    throw new SandboxPluginError(
      413,
      'WORKSPACE_SYNC_TOO_LARGE',
      `Compressed workspace archive exceeds limit (${MAX_WORKSPACE_ARCHIVE_BYTES} bytes)`,
    );
  }
  const archiveSha256 = sha256Hex(gzipBuf);
  return {
    specVersion: 1,
    projectName: cleanProjectName,
    workspaceSlug: safeSlug,
    excludedRules: [...DEFAULT_WORKSPACE_EXCLUDED_RULES],
    fileCount: entries.length,
    totalBytes,
    workspaceDigest,
    codec: 'gzip',
    archiveSha256,
    archiveBase64: gzipBuf.toString('base64'),
  };
}

function computeContentDigest(sessionId, jsonlBytes, attachmentEntries) {
  const jsonlSha = sha256Hex(jsonlBytes);
  const sortedAtts = [...attachmentEntries]
    .map((item) => ({
      sha256: String(item.sha256).toLowerCase(),
      kind: item.kind === 'file' ? 'file' : 'image',
      bytes: Number(item.bytes ?? 0),
    }))
    .sort((a, b) => a.sha256.localeCompare(b.sha256) || a.kind.localeCompare(b.kind));

  const canonical = JSON.stringify({
    specVersion: 1,
    sessionId,
    jsonlSha256: jsonlSha,
    attachments: sortedAtts,
  });
  return {
    contentDigest: sha256Hex(Buffer.from(canonical, 'utf8')),
    jsonlSha256: jsonlSha,
  };
}

/**
 * Strictly parse and verify Harness v4 JSONL bytes from disk:
 * - line 0 must be valid JSON header `{ type: 'session', version: 4, id, cwd }`
 * - every subsequent line must be valid JSON object with `type` and integer `seq >= 0`
 * - `seq` must be strictly contiguous (`prev + 1`, no duplicates, no gaps, no out-of-order)
 */
export function parseAndVerifySessionJsonl(rawBytes, options = {}) {
  const text = decodeSessionDiskText(rawBytes);
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Session JSONL file is empty');
  }

  let header;
  try {
    header = JSON.parse(lines[0]);
  } catch {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Session JSONL header is not valid JSON');
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Session JSONL header must be an object');
  }
  if (header.type !== 'session') {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Invalid session header type: ${String(header.type)}`);
  }
  if (header.version !== 4) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Unsupported session header version: ${String(header.version)}`);
  }
  if (typeof header.id !== 'string' || !SAFE_ID_RE.test(header.id.trim())) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Session header id is missing or invalid');
  }
  if (options.expectedSessionId && header.id !== options.expectedSessionId) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Session header id mismatch: expected ${options.expectedSessionId}, got ${header.id}`,
    );
  }
  if (typeof header.cwd !== 'string' || header.cwd.trim().length === 0) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Session header cwd is missing or empty');
  }
  if (options.expectedCwd && resolve(header.cwd) !== resolve(options.expectedCwd)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Session header cwd mismatch: expected ${options.expectedCwd}, got ${header.cwd}`,
    );
  }

  const events = [];
  let prevSeq = null;
  for (let i = 1; i < lines.length; i += 1) {
    let evt;
    try {
      evt = JSON.parse(lines[i]);
    } catch {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Corrupt JSON at JSONL line ${i + 1}`,
      );
    }
    if (!evt || typeof evt !== 'object' || Array.isArray(evt)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Event at JSONL line ${i + 1} must be an object`,
      );
    }
    if (typeof evt.type !== 'string' || evt.type.trim().length === 0) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Event at JSONL line ${i + 1} is missing type`,
      );
    }
    if (typeof evt.seq !== 'number' || !Number.isInteger(evt.seq) || evt.seq < 0) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Event at JSONL line ${i + 1} has invalid seq: ${String(evt.seq)}`,
      );
    }
    if (prevSeq !== null && evt.seq !== prevSeq + 1) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Non-contiguous event seq at JSONL line ${i + 1}: expected ${prevSeq + 1}, got ${evt.seq}`,
      );
    }
    prevSeq = evt.seq;
    events.push(evt);
  }

  const tailSeq = events.length > 0 ? events[events.length - 1].seq : -1;
  return { header, events, tailSeq };
}

/**
 * Re-read written JSONL and every attachment file from disk and strictly verify:
 * header, line-by-line JSONL parse, contiguous seq, attachment SHA-256, and contentDigest.
 */
function verifySessionDiskArtifacts({
  sessionPath,
  expectedSessionId,
  expectedCwd,
  attachmentChecks,
}) {
  if (!existsSync(sessionPath)) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Session JSONL missing at ${sessionPath}`);
  }
  const jsonlBytes = readFileSync(sessionPath);
  const parsed = parseAndVerifySessionJsonl(jsonlBytes, {
    expectedSessionId,
    expectedCwd,
  });

  const verifiedAttachments = [];
  for (const att of attachmentChecks) {
    const expectedSha = String(att.sha256 || '').trim().toLowerCase();
    if (!SHA256_HEX_RE.test(expectedSha)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Invalid attachment sha256: ${att.sha256}`);
    }
    if (!existsSync(att.filePath)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Expected attachment missing on disk: ${expectedSha}`,
      );
    }
    const bytes = readFileSync(att.filePath);
    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, expectedSha)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Attachment ${expectedSha} failed disk readback SHA-256 verification (actual ${actualSha})`,
      );
    }
    verifiedAttachments.push({
      sha256: expectedSha,
      kind: att.kind === 'file' ? 'file' : 'image',
      bytes: bytes.byteLength,
    });
  }

  const { contentDigest, jsonlSha256 } = computeContentDigest(
    parsed.header.id,
    jsonlBytes,
    verifiedAttachments,
  );

  return {
    verified: true,
    header: parsed.header,
    events: parsed.events,
    tailSeq: parsed.tailSeq,
    eventCount: parsed.events.length,
    attachmentCount: verifiedAttachments.length,
    contentDigest,
    jsonlSha256,
  };
}

function positiveIntOr(v, prev) {
  return Number.isInteger(v) && Number(v) > 0 ? Number(v) : prev;
}

function attachmentShaFromObj(obj) {
  const refStr = typeof obj.attachmentId === 'string'
    ? obj.attachmentId
    : (typeof obj.sha256 === 'string' ? obj.sha256 : '');
  const idMatch =
    ATTACHMENT_ID_SHA_RE.exec(refStr) ||
    (SHA256_HEX_RE.test(refStr.toLowerCase()) ? [refStr, refStr] : null);
  return idMatch ? idMatch[1].toLowerCase() : '';
}

function recordAttachmentMetadata(obj, found) {
  const sha = attachmentShaFromObj(obj);
  if (!sha) return;
  const kind = obj.kind === 'file' || obj.type === 'file' ||
    (obj.attachmentId && obj.name && !obj.mediaType && obj.kind !== 'image') ? 'file' : 'image';
  const prev = found.get(sha);
  const originalName = typeof obj.originalName === 'string'
    ? obj.originalName
    : (typeof obj.name === 'string' ? obj.name : obj.filename ?? prev?.originalName);
  found.set(sha, {
    sha256: sha,
    kind: prev?.kind === 'file' ? 'file' : kind,
    required: Boolean(prev?.required || obj.attachmentId || obj.kind === 'file' || obj.kind === 'image'),
    mediaType: typeof obj.mediaType === 'string' ? obj.mediaType : prev?.mediaType,
    originalName,
    width: positiveIntOr(obj.width, prev?.width),
    height: positiveIntOr(obj.height, prev?.height),
  });
}

function collectAttachmentRefs(value, found) {
  if (typeof value === 'string') {
    const m = ATTACHMENT_ID_SHA_RE.exec(value);
    if (m && !found.has(m[1].toLowerCase())) {
      found.set(m[1].toLowerCase(), { sha256: m[1].toLowerCase(), kind: 'image' });
    }
    return;
  }
  if (!value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) collectAttachmentRefs(item, found);
    return;
  }
  recordAttachmentMetadata(value, found);
  for (const child of Object.values(value)) {
    collectAttachmentRefs(child, found);
  }
}

function extractTitleFromEvents(events) {
  let explicitTitle = '';
  let presentationTitle = '';
  for (const evt of events) {
    if (!evt || typeof evt !== 'object') continue;
    const data = evt.data && typeof evt.data === 'object' ? evt.data : null;
    if (evt.type === 'session/title' && typeof data?.title === 'string' && data.title.trim()) {
      explicitTitle = data.title.trim();
    } else if (
      evt.type === 'session/presentation' &&
      typeof data?.title === 'string' &&
      data.title.trim()
    ) {
      presentationTitle = data.title.trim();
    }
  }
  return explicitTitle || presentationTitle || '';
}

function buildJsonlPayloadBuffer(sessionId, resolvedCwd, body) {
  if (typeof body?.rawJsonl === 'string') {
    const rawBuf = Buffer.from(body.rawJsonl, 'utf8');
    // Validate strictly before writing so corrupted payloads are rejected immediately
    parseAndVerifySessionJsonl(rawBuf, { expectedSessionId: sessionId });
    return rawBuf;
  }

  const lineage = body?.lineage && typeof body.lineage === 'object' ? body.lineage : {};
  const createdAt =
    typeof body?.createdAtMs === 'number' && Number.isFinite(body.createdAtMs) && body.createdAtMs > 0
      ? Math.trunc(body.createdAtMs)
      : Date.now();
  const updatedAt =
    typeof body?.updatedAtMs === 'number' && Number.isFinite(body.updatedAtMs) && body.updatedAtMs > 0
      ? Math.trunc(body.updatedAtMs)
      : createdAt;

  const header = {
    type: 'session',
    version: 4,
    id: sessionId,
    createdAt,
    cwd: resolvedCwd,
    isSeeded: Boolean(lineage.isSeeded),
    delegationDepth:
      typeof lineage.delegationDepth === 'number' && Number.isFinite(lineage.delegationDepth)
        ? Math.max(0, Math.min(64, Math.floor(lineage.delegationDepth)))
        : 0,
  };
  if (typeof lineage.parentSessionId === 'string' && lineage.parentSessionId.trim()) {
    header.parentSession = lineage.parentSessionId.trim();
  }
  if (typeof lineage.agentPreset === 'string' && lineage.agentPreset.trim()) {
    header.agentPreset = lineage.agentPreset.trim();
  }

  const rawEvents = Array.isArray(body?.events) ? body.events : [];
  const normalizedEvents = [];
  for (let idx = 0; idx < rawEvents.length; idx += 1) {
    const e = rawEvents[idx];
    if (!e || typeof e !== 'object' || Array.isArray(e) || typeof e.type !== 'string' || !e.type.trim()) {
      throw new SandboxPluginError(400, 'VERIFICATION_FAILED', `Invalid event at index ${idx}`);
    }
    let seq;
    if (e.seq === undefined) {
      seq = idx;
    } else if (typeof e.seq === 'number' && Number.isInteger(e.seq) && e.seq >= 0) {
      seq = e.seq;
    } else {
      throw new SandboxPluginError(
        400,
        'VERIFICATION_FAILED',
        `Event at index ${idx} has invalid seq: ${String(e.seq)}`,
      );
    }
    normalizedEvents.push({
      seq,
      type: e.type,
      time: typeof e.time === 'number' && Number.isFinite(e.time) ? Math.trunc(e.time) : createdAt,
      data: e.data ?? {},
      ...(e.surfaceOp !== undefined ? { surfaceOp: e.surfaceOp } : {}),
      ...(e.sourceEventSeqs !== undefined ? { sourceEventSeqs: e.sourceEventSeqs } : {}),
      ...(e.ignorable !== undefined ? { ignorable: Boolean(e.ignorable) } : {}),
    });
  }
  normalizedEvents.sort((a, b) => a.seq - b.seq);
  for (let i = 1; i < normalizedEvents.length; i += 1) {
    if (normalizedEvents[i].seq !== normalizedEvents[i - 1].seq + 1) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Non-contiguous event sequence between ${normalizedEvents[i - 1].seq} and ${normalizedEvents[i].seq}`,
      );
    }
  }

  const title = typeof body?.title === 'string' ? body.title.trim() : '';
  const hasTitleEvent = normalizedEvents.some(
    (evt) =>
      evt.type === 'session/title' ||
      (evt.type === 'session/presentation' &&
        evt.data &&
        typeof evt.data === 'object' &&
        typeof evt.data.title === 'string' &&
        evt.data.title.trim().length > 0),
  );
  // A staged switch commits the exact sealed log. A generated title would advance the watermark.
  if (body?.sealedEventCount !== undefined && body.sealedEventCount !== normalizedEvents.length) {
    throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'The sealed event count does not match');
  }
  if (body?.sealedEventCount === undefined && !hasTitleEvent && title) {
    const nextSeq = normalizedEvents.length > 0 ? normalizedEvents[normalizedEvents.length - 1].seq + 1 : 0;
    normalizedEvents.push({
      seq: nextSeq,
      type: 'session/title',
      time: updatedAt,
      data: { title, messageSeqs: [], source: { kind: 'user' } },
    });
  }

  const lines = [JSON.stringify(header), ...normalizedEvents.map((e) => JSON.stringify(e))];
  return Buffer.from(`${lines.join('\n')}\n`, 'utf8');
}

function prepareAndVerifyInputAttachments(body) {
  const attachments = Array.isArray(body?.attachments) ? body.attachments : [];
  if (attachments.length > MAX_ATTACHMENT_COUNT) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Too many attachments (${attachments.length} > ${MAX_ATTACHMENT_COUNT})`);
  }
  const blobs = body?.blobs && typeof body.blobs === 'object' && !Array.isArray(body.blobs) ? body.blobs : {};
  const prepared = [];
  const seen = new Set();
  let totalBytes = 0;

  for (const att of attachments) {
    const sha = typeof att?.sha256 === 'string' ? att.sha256.trim().toLowerCase() : '';
    if (!SHA256_HEX_RE.test(sha)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Invalid attachment sha256: ${String(att?.sha256 || '')}`);
    }
    const kind = att?.kind === 'file' ? 'file' : 'image';
    const subdir = kind === 'file' ? 'file-objects' : 'objects';
    const dedupKey = `${subdir}:${sha}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const b64 = blobs[sha] ?? blobs[att.sha256];
    if (typeof b64 !== 'string') {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Missing attachment blob for ${sha}`);
    }
    const bytes = Buffer.from(b64, 'base64');
    if (bytes.byteLength > MAX_SINGLE_ATTACHMENT_BYTES) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Attachment ${sha} exceeds single-file limit`);
    }
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Total attachment size exceeds limit');
    }
    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, sha)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Attachment blob ${sha} failed SHA-256 verification`,
      );
    }
    prepared.push({
      sha256: sha,
      kind,
      subdir,
      bytes,
      sizeBytes: bytes.byteLength,
    });
  }
  return prepared;
}

async function observeSessionStrict(sessionQuery, sessionId) {
  if (!sessionQuery || typeof sessionQuery.observeSession !== 'function') {
    return { checked: false };
  }
  let observation = null;
  try {
    observation = await sessionQuery.observeSession(sessionId);
    if (!observation) {
      throw new SandboxPluginError(
        500,
        'VERIFICATION_FAILED',
        `Session ${sessionId} written to disk but sessionQuery.observeSession returned null`,
      );
    }
    return { checked: true };
  } catch (err) {
    if (err instanceof SandboxPluginError) throw err;
    throw new SandboxPluginError(
      500,
      'VERIFICATION_FAILED',
      `Session ${sessionId} failed sessionQuery verification: ${err instanceof Error ? err.message : String(err)}`,
    );
  } finally {
    try {
      if (typeof observation?.[Symbol.dispose] === 'function') {
        observation[Symbol.dispose]();
      } else if (typeof observation?.dispose === 'function') {
        await observation.dispose();
      }
    } catch {
      // Ignore dispose error
    }
  }
}

function getReceiptPath(dshHome, operationId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, RECEIPTS_ROOT_DIR, `${operationId}.json`));
}

function getStagingDir(dshHome, operationId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, STAGING_ROOT_DIR, operationId));
}

function getFreezePath(dshHome, sessionId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, FROZEN_ROOT_DIR, `${sessionId}.json`));
}

export function storeRunnerUpload(dshHome, sessionId, bytes, name, mediaType) {
  assertSessionWritable(dshHome, sessionId);
  if (!bytes.length || bytes.length > MAX_SINGLE_ATTACHMENT_BYTES ||
      (mediaType && !['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(mediaType))) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Unsupported file');
  }
  const sha = sha256Hex(bytes);
  const dir = mediaType ? 'objects' : 'file-objects';
  const file = assertNoSymlinkUnder(dshHome, join(dshHome, 'attachments', 'v1', dir, sha.slice(0, 2), sha));
  atomicWriteFile(file, bytes);
  const ref = { attachmentId: 'sha256:' + sha, bytes: bytes.length,
    name: basename(String(name || 'attachment').replace(/\\/g, '/')).replace(/\0/g, '').slice(0, 255),
    ...(mediaType ? { mediaType } : {}) };
  return { receiptId: randomUUID(), ...(mediaType ? { image: ref } : { file: ref }) };
}

// Control requests and timeout compensation share a queue per volume. This
// prevents late async observations from re-freezing an already aborted source.
const pendingChanges = new Map();
const publishingSessions = new Set();
function changeVolume(home, task) {
  const previous = pendingChanges.get(home) ?? Promise.resolve();
  const result = previous.then(task, task);
  pendingChanges.set(home, result);
  return result.finally(() => {
    if (pendingChanges.get(home) === result) pendingChanges.delete(home);
  });
}

function installSessionGuard(ctx, dshHome) {
  function assertWritable({ entityKind, entityId }) {
    if (entityKind === 'session') assertSessionWritable(dshHome, entityId);
  }
  ctx.provide?.('entityPlacement', { assertWritable });
  ctx.on?.('agent/pre-step', ({ agent }, next) => {
    try {
      assertSessionWritable(dshHome, agent.id);
    } catch {
      return { kind: 'reject', reason: 'session/writer-held' };
    }
    return next();
  });
}

async function quiesceSession(ctx, id) {
  const active = await ctx.waterfall?.('workspace/session-activity', { sessionId: id }, async () => []);
  if (active?.length || ctx.get('agents')?.get(id)?.status === 'running') {
    throw new SandboxPluginError(409, 'SESSION_BUSY', 'Finish the current turn before switching');
  }
  await ctx.get('sessionPersistence')?.flush();
}

export function assertSessionWritable(dshHome, sessionId) {
  const marker = getFreezePath(dshHome, assertSafeId(sessionId, 'sessionId'));
  if (publishingSessions.has(marker) || existsSync(marker)) {
    throw new SandboxPluginError(409, 'session/writer-held', 'Session is frozen for a transfer');
  }
}

// The embedded runner writes exactly the file read by live export and
// stopped-volume recovery. runner-state.json only indexes these logs.
export function openRunnerJournal(dshHome, record, { existingOnly = false } = {}) {
  const id = assertSafeId(record.sessionId, 'sessionId');
  const cwd = record.cwd || join(dshHome, 'workspace');
  const existing = findActiveSessionFileOnDisk(dshHome, id, cwd);
  if (existing) return parseAndVerifySessionJsonl(readFileSync(existing), {
    expectedSessionId: id, ...(existingOnly && record.cwd ? { expectedCwd: record.cwd } : {}),
  });
  if (existingOnly) throw new SandboxPluginError(409, 'VERIFICATION_FAILED', 'Activated journal is missing');
  assertSessionWritable(dshHome, id);
  const target = assertNoSymlinkUnder(dshHome, join(dshHome, 'sessions', projectKey(cwd),
    encodeSegment(id), 'session.v4.jsonl'));
  const header = {
    type: 'session', version: 4, id, cwd,
    createdAt: record.createdAt ?? record.updatedAt ?? Date.now(),
    isSeeded: Boolean(record.isSeeded), delegationDepth: record.delegationDepth ?? 0,
    ...(record.agentPreset ? { agentPreset: record.agentPreset } : {}),
  };
  const events = record.events ?? [];
  const bytes = Buffer.from([header, ...events].map((row) => JSON.stringify(row)).join('\n') + '\n');
  const log = parseAndVerifySessionJsonl(bytes, { expectedSessionId: id });
  atomicWriteFile(target, bytes);
  return log;
}

export function appendRunnerEvents(dshHome, record, batch) {
  const id = record.sessionId;
  assertSessionWritable(dshHome, id);
  const file = findActiveSessionFileOnDisk(dshHome, id, record.cwd);
  if (!file) throw new SandboxPluginError(404, 'session/not-found', 'Missing durable session');
  const { header, events } = parseAndVerifySessionJsonl(readFileSync(file), { expectedSessionId: id });
  if (!batch.length || (events.at(-1)?.seq ?? -1) + 1 !== events.length ||
      batch.some((event, offset) => event.seq !== events.length + offset)) {
    throw new SandboxPluginError(409, 'session/writer-held', 'Session changed during write');
  }
  events.push(...batch);
  const text = [header, ...events].map((row) => JSON.stringify(row)).join('\n') + '\n';
  atomicWriteFile(file, encodeSessionDiskBuffer(text, file.endsWith('.zstd') ? 'zstd' : 'none'));
  return events;
}

function getActiveMetaPath(dshHome, sessionId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, ACTIVE_ROOT_DIR, `${sessionId}.json`));
}

function findActiveSessionFileOnDisk(dshHome, sessionId, preferredCwd = '') {
  const sessionsRoot = assertNoSymlinkUnder(dshHome, join(dshHome, 'sessions'));
  if (!existsSync(sessionsRoot)) return null;

  const encodedSession = encodeSegment(sessionId);
  const candidateNames = ['session.v4.jsonl.zstd', 'session.v4.jsonl'];
  if (preferredCwd) {
    for (const fileName of candidateNames) {
      const preferredPath = assertNoSymlinkUnder(
        dshHome,
        join(sessionsRoot, projectKey(preferredCwd), encodedSession, fileName),
      );
      if (existsSync(preferredPath)) {
        return preferredPath;
      }
    }
  }

  let bestMatch = null;
  let bestMtime = -1;
  const projectEntries = readdirSync(sessionsRoot, { withFileTypes: true });
  for (const entry of projectEntries) {
    if (entry.name.startsWith('.') || entry.isSymbolicLink() || !entry.isDirectory()) continue;
    for (const fileName of candidateNames) {
      const candidate = assertNoSymlinkUnder(
        dshHome,
        join(sessionsRoot, entry.name, encodedSession, fileName),
      );
      if (!existsSync(candidate)) continue;
      const st = statSync(candidate);
      if (st.isFile() && st.mtimeMs >= bestMtime) {
        bestMtime = st.mtimeMs;
        bestMatch = candidate;
      }
    }
  }
  return bestMatch;
}

/**
 * Upgradeable, idempotent, strictly-verified materialization handler
 * supporting both isolated staging (`staging: true`) and direct active writes.
 */
export function handleMaterializeSession(options) {
  return changeVolume(options.dshHome, () => stageSession(options));
}

async function stageSession({
  dshHome,
  workspaceRoot,
  configuredSpaceId = '',
  sessionQuery = null,
  body,
}) {
  const rawSessionId = assertSafeId(body?.rawSessionId ?? body?.sessionId, 'sessionId');
  const staging = body?.staging === true;
  const rawOperationId = typeof body?.operationId === 'string' ? body.operationId.trim() : '';
  if (staging && !rawOperationId) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'operationId is required when staging is true');
  }
  const operationId = rawOperationId ? assertSafeId(rawOperationId, 'operationId') : '';
  const requestedRootDigest = normalizeDigest(body?.rootDigest, 'rootDigest');
  const expectedContentDigest = normalizeDigest(body?.expectedContentDigest, 'expectedContentDigest');
  const targetInstanceId =
    (typeof body?.targetInstanceId === 'string' && body.targetInstanceId.trim()) ||
    (process.env.WISLE_RUNNER_ID || '').trim() ||
    configuredSpaceId ||
    'sandbox';
  const targetMode =
    (typeof body?.targetMode === 'string' && body.targetMode.trim()) || 'cloud-sandbox';
  const leaseEpoch =
    body?.leaseEpoch === undefined || body?.leaseEpoch === null
      ? undefined
      : Number(body.leaseEpoch);
  if (leaseEpoch !== undefined && (!Number.isInteger(leaseEpoch) || leaseEpoch < 0)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'leaseEpoch must be a non-negative integer');
  }
  const expectedOwnerTag =
    typeof body?.expectedOwnerTag === 'string' && body.expectedOwnerTag.trim()
      ? body.expectedOwnerTag.trim()
      : undefined;
  const botHomeRel =
    typeof body?.botHomeRel === 'string' && body.botHomeRel.trim()
      ? body.botHomeRel.trim()
      : undefined;

  mkdirSync(dshHome, { recursive: true });
  mkdirSync(workspaceRoot, { recursive: true });

  let decodedWorkspace = null;
  let workspaceTargetDir = '';
  if (body?.workspaceSnapshot !== undefined && body?.workspaceSnapshot !== null) {
    if (botHomeRel) {
      throw new SandboxPluginError(
        400,
        'VALIDATION_ERROR',
        'workspaceSnapshot cannot be combined with botHomeRel',
      );
    }
    decodedWorkspace = verifyAndDecodeWorkspaceSnapshot(body.workspaceSnapshot);
    const projectsRoot = assertNoSymlinkUnder(dshHome, join(workspaceRoot, 'projects'));
    workspaceTargetDir = assertNoSymlinkUnder(
      dshHome,
      join(projectsRoot, decodedWorkspace.workspaceSlug),
    );
    assertNoSymlinkUnder(workspaceRoot, workspaceTargetDir);
  }

  const resolvedCwd = decodedWorkspace
    ? workspaceTargetDir
    : resolveSessionCwd(dshHome, workspaceRoot, body);
  const preparedAttachments = prepareAndVerifyInputAttachments(body);
  const prior = operationId ? readJsonFileIfExists(getReceiptPath(dshHome, operationId)) : null;
  const inputCreatedAt = prior?.inputCreatedAt ?? Date.now();
  const jsonlBuffer = buildJsonlPayloadBuffer(rawSessionId, resolvedCwd, {
    ...body, createdAtMs: body.createdAtMs > 0 ? body.createdAtMs : inputCreatedAt,
  });
  const preComputed = computeContentDigest(
    rawSessionId,
    jsonlBuffer,
    preparedAttachments.map((a) => ({ sha256: a.sha256, kind: a.kind, bytes: a.sizeBytes })),
  );
  if (expectedContentDigest && !sha256EqualHex(preComputed.contentDigest, expectedContentDigest)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Content digest mismatch: expected ${expectedContentDigest}, computed ${preComputed.contentDigest}`,
    );
  }
  // The on-disk contentDigest covers compressed bytes. Verify retries against
  // the uncompressed request and its workspace, independent of disk encoding.
  const inputDigest = sha256Hex(Buffer.from(JSON.stringify([preComputed.contentDigest,
    decodedWorkspace?.workspaceDigest, decodedWorkspace?.workspaceSlug, targetMode, expectedOwnerTag, botHomeRel])));
  const effectiveRootDigest = requestedRootDigest || preComputed.contentDigest;

  // Idempotency check keyed by (operationId, rootDigest, targetInstanceId)
  if (operationId) {
    const existingReceipt = prior;
    if (existingReceipt && existingReceipt.operationId === operationId) {
      if (!sha256EqualHex(existingReceipt.rootDigest, effectiveRootDigest)) {
        throw new SandboxPluginError(
          409,
          'IDEMPOTENCY_DIGEST_MISMATCH',
          `operationId ${operationId} already recorded with a different rootDigest`,
        );
      }
      if (existingReceipt.targetInstanceId !== targetInstanceId) {
        throw new SandboxPluginError(
          409,
          'IDEMPOTENCY_DIGEST_MISMATCH',
          `operationId ${operationId} already recorded for targetInstanceId ${existingReceipt.targetInstanceId}`,
        );
      }
      if (existingReceipt.discarded || existingReceipt.rawSessionId !== rawSessionId ||
          (existingReceipt.inputDigest && !sha256EqualHex(existingReceipt.inputDigest, inputDigest))) {
        throw new SandboxPluginError(409, 'IDEMPOTENCY_DIGEST_MISMATCH', 'Session staging identity changed');
      }
      if (existingReceipt.staged && !existingReceipt.activated) {
        const stagingDir = getStagingDir(dshHome, operationId);
        const manifest = readJsonFileIfExists(assertNoSymlinkUnder(dshHome, join(stagingDir, 'manifest.json')));
        if (!manifest || !sha256EqualHex(manifest.contentDigest, existingReceipt.contentDigest)) {
          throw new SandboxPluginError(409, 'STAGING_NOT_FOUND', 'Staged session is missing or invalid');
        }
        const recheck = verifySessionDiskArtifacts({
          sessionPath: assertNoSymlinkUnder(dshHome, join(stagingDir, manifest.jsonlRelPath)),
          expectedSessionId: manifest.rawSessionId,
          expectedCwd: manifest.cwd,
          attachmentChecks: (manifest.attachments || []).map((a) => ({
            sha256: a.sha256,
            kind: a.kind,
            filePath: assertNoSymlinkUnder(dshHome, join(stagingDir, a.stagedRelPath)),
          })),
        });
        if (!sha256EqualHex(recheck.contentDigest, manifest.contentDigest)) {
          throw new SandboxPluginError(
            422,
            'VERIFICATION_FAILED',
            `Staged files for operationId ${operationId} failed integrity recheck`,
          );
        }
        if (manifest.workspace) {
          const stagedWorkspaceDir = assertNoSymlinkUnder(dshHome, join(stagingDir, 'workspace'));
          verifyWorkspaceFilesOnDisk(stagedWorkspaceDir, manifest.workspace);
        }
      }
      return {
        ...existingReceipt.receipt,
        idempotentReplay: true,
      };
    }
  }

  // Reject direct active writes when the session is durably frozen under another operation
  if (!staging) {
    const freezeRecord = readJsonFileIfExists(getFreezePath(dshHome, rawSessionId));
    if (freezeRecord && freezeRecord.freezeOperationId !== operationId) {
      throw new SandboxPluginError(
        409,
        'SESSION_FROZEN',
        `Session ${rawSessionId} is durably frozen by operation ${freezeRecord.freezeOperationId}`,
      );
    }
  }

  const sessionCompression = resolveSessionCompression();
  const sessionFileName = sessionCompression === 'zstd' ? 'session.v4.jsonl.zstd' : 'session.v4.jsonl';
  const diskSessionBuffer = encodeSessionDiskBuffer(jsonlBuffer, sessionCompression);
  const finalSessionRelPath = join('sessions', projectKey(resolvedCwd), encodeSegment(rawSessionId), sessionFileName);

  if (staging) {
    const stagingDir = getStagingDir(dshHome, operationId);
    try {
      mkdirSync(stagingDir, { recursive: true });
      const stagedAttachments = [];
      for (const att of preparedAttachments) {
        const stagedRelPath = join('attachments', att.subdir, att.sha256.slice(0, 2), att.sha256);
        const stagedPath = assertNoSymlinkUnder(dshHome, join(stagingDir, stagedRelPath));
        atomicWriteFile(stagedPath, att.bytes);
        stagedAttachments.push({
          sha256: att.sha256,
          kind: att.kind,
          subdir: att.subdir,
          sizeBytes: att.sizeBytes,
          stagedRelPath,
          finalRelPath: join('attachments', 'v1', att.subdir, att.sha256.slice(0, 2), att.sha256),
          filePath: stagedPath,
        });
      }

      const jsonlRelPath = sessionFileName;
      const stagedSessionPath = assertNoSymlinkUnder(dshHome, join(stagingDir, jsonlRelPath));
      atomicWriteFile(stagedSessionPath, diskSessionBuffer);

      const verified = verifySessionDiskArtifacts({
        sessionPath: stagedSessionPath,
        expectedSessionId: rawSessionId,
        expectedCwd: resolvedCwd,
        attachmentChecks: stagedAttachments.map((a) => ({
          sha256: a.sha256,
          kind: a.kind,
          filePath: a.filePath,
        })),
      });

      let stagedWorkspaceManifest = null;
      if (decodedWorkspace) {
        const stagingWorkspaceDir = assertNoSymlinkUnder(dshHome, join(stagingDir, 'workspace'));
        mkdirSync(stagingWorkspaceDir, { recursive: true });
        for (const item of decodedWorkspace.files) {
          const destPath = assertNoSymlinkUnder(
            stagingWorkspaceDir,
            join(stagingWorkspaceDir, ...item.relPath.split('/')),
          );
          atomicWriteFile(destPath, item.buffer);
        }
        stagedWorkspaceManifest = {
          projectName: decodedWorkspace.projectName,
          workspaceSlug: decodedWorkspace.workspaceSlug,
          targetDir: workspaceTargetDir,
          workspaceDigest: decodedWorkspace.workspaceDigest,
          fileCount: decodedWorkspace.fileCount,
          totalBytes: decodedWorkspace.totalBytes,
          files: decodedWorkspace.files.map(({ buffer: _omit, ...meta }) => meta),
        };
        verifyWorkspaceFilesOnDisk(stagingWorkspaceDir, stagedWorkspaceManifest);
      }

      const receipt = {
        ok: true,
        verified: true,
        operationId,
        rawSessionId,
        sessionId: rawSessionId,
        rootDigest: effectiveRootDigest,
        contentDigest: verified.contentDigest,
        targetMode,
        targetInstanceId,
        cwd: resolvedCwd,
        eventCount: verified.eventCount,
        attachmentCount: verified.attachmentCount,
        staged: true,
        ...(stagedWorkspaceManifest
          ? {
              workspaceSynced: true,
              workspaceDigest: stagedWorkspaceManifest.workspaceDigest,
              workspaceFileCount: stagedWorkspaceManifest.fileCount,
            }
          : {}),
      };

      const manifest = {
        specVersion: 1,
        operationId,
        rawSessionId,
        sessionId: rawSessionId,
        rootDigest: effectiveRootDigest,
        contentDigest: verified.contentDigest,
        jsonlSha256: verified.jsonlSha256,
        targetMode,
        targetInstanceId,
        ...(leaseEpoch !== undefined ? { leaseEpoch } : {}),
        ...(expectedOwnerTag ? { expectedOwnerTag } : {}),
        ...(botHomeRel ? { botHomeRel } : {}),
        ...(stagedWorkspaceManifest ? { workspace: stagedWorkspaceManifest } : {}),
        cwd: resolvedCwd,
        eventCount: verified.eventCount,
        attachmentCount: verified.attachmentCount,
        tailSeq: verified.tailSeq,
        jsonlRelPath,
        finalSessionRelPath,
        attachments: stagedAttachments.map(({ filePath: _omit, ...rest }) => rest),
        createdAtMs: Date.now(),
      };
      atomicWriteFile(
        assertNoSymlinkUnder(dshHome, join(stagingDir, 'manifest.json')),
        JSON.stringify(manifest, null, 2),
      );
      atomicWriteFile(
        getReceiptPath(dshHome, operationId),
        JSON.stringify(
          {
            operationId,
            rootDigest: effectiveRootDigest,
            inputDigest, inputCreatedAt,
            contentDigest: verified.contentDigest,
            targetInstanceId,
            targetMode,
            rawSessionId,
            staged: true,
            activated: false,
            discarded: false,
            receipt,
            updatedAtMs: Date.now(),
          },
          null,
          2,
        ),
      );

      return receipt;
    } catch (err) {
      try {
        rmSync(stagingDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of failed staging dir
      }
      throw err;
    }
  }

  // Non-staging direct materialization to active sessions/ (strictly verified)
  const writtenAttachments = [];
  let writtenSessionPath = null;
  try {
    const attachmentChecks = [];
    for (const att of preparedAttachments) {
      const targetPath = assertNoSymlinkUnder(
        dshHome,
        join(dshHome, 'attachments', 'v1', att.subdir, att.sha256.slice(0, 2), att.sha256),
      );
      if (!existsSync(targetPath)) {
        atomicWriteFile(targetPath, att.bytes);
        writtenAttachments.push(targetPath);
      }
      attachmentChecks.push({
        sha256: att.sha256,
        kind: att.kind,
        filePath: targetPath,
      });
    }

    if (decodedWorkspace) {
      const directStagingDir = assertNoSymlinkUnder(
        dshHome,
        join(dshHome, STAGING_ROOT_DIR, `direct-ws-${randomUUID()}`),
      );
      try {
        mkdirSync(directStagingDir, { recursive: true });
        for (const item of decodedWorkspace.files) {
          const destPath = assertNoSymlinkUnder(
            directStagingDir,
            join(directStagingDir, ...item.relPath.split('/')),
          );
          atomicWriteFile(destPath, item.buffer);
        }
        const directWsManifest = {
          projectName: decodedWorkspace.projectName,
          workspaceSlug: decodedWorkspace.workspaceSlug,
          targetDir: workspaceTargetDir,
          workspaceDigest: decodedWorkspace.workspaceDigest,
          fileCount: decodedWorkspace.fileCount,
          totalBytes: decodedWorkspace.totalBytes,
          files: decodedWorkspace.files.map(({ buffer: _omit, ...meta }) => meta),
        };
        verifyWorkspaceFilesOnDisk(directStagingDir, directWsManifest);
        promoteStagedWorkspaceToLive(dshHome, workspaceRoot, directStagingDir, directWsManifest);
      } finally {
        try {
          rmSync(directStagingDir, { recursive: true, force: true });
        } catch {
          // Best-effort cleanup
        }
      }
    }

    const sessionPath = assertNoSymlinkUnder(dshHome, join(dshHome, finalSessionRelPath));
    atomicWriteFile(sessionPath, diskSessionBuffer);
    writtenSessionPath = sessionPath;

    const verified = verifySessionDiskArtifacts({
      sessionPath,
      expectedSessionId: rawSessionId,
      expectedCwd: resolvedCwd,
      attachmentChecks,
    });

    await observeSessionStrict(sessionQuery, rawSessionId);

    const receipt = {
      ok: true,
      verified: true,
      ...(operationId ? { operationId } : {}),
      rawSessionId,
      sessionId: rawSessionId,
      rootDigest: effectiveRootDigest,
      contentDigest: verified.contentDigest,
      targetMode,
      targetInstanceId,
      cwd: resolvedCwd,
      eventCount: verified.eventCount,
      attachmentCount: verified.attachmentCount,
      staged: false,
      ...(decodedWorkspace
        ? {
            workspaceSynced: true,
            workspaceDigest: decodedWorkspace.workspaceDigest,
            workspaceFileCount: decodedWorkspace.fileCount,
          }
        : {}),
    };

    if (operationId) {
      atomicWriteFile(
        getReceiptPath(dshHome, operationId),
        JSON.stringify(
          {
            operationId,
            rootDigest: effectiveRootDigest,
            inputDigest, inputCreatedAt,
            contentDigest: verified.contentDigest,
            targetInstanceId,
            targetMode,
            rawSessionId,
            staged: false,
            activated: true,
            discarded: false,
            receipt,
            updatedAtMs: Date.now(),
          },
          null,
          2,
        ),
      );
    }

    return receipt;
  } catch (err) {
    if (writtenSessionPath) {
      try {
        rmSync(writtenSessionPath, { force: true });
      } catch {
        // Best-effort cleanup
      }
    }
    for (const p of writtenAttachments) {
      try {
        rmSync(p, { force: true });
      } catch {
        // Best-effort cleanup
      }
    }
    throw err;
  }
}

/**
 * Export the live Harness session directly from `<dshHome>/sessions/` + verified
 * `<dshHome>/attachments/v1/` blobs, optionally installing a durable freeze marker.
 */
export function handleExportActiveSession(options) {
  const { dshHome, body, ctx } = options;
  if (!body?.freezeOperationId) return exportJournal(options);
  return changeVolume(dshHome, async () => {
    const id = assertSafeId(body.sessionId ?? body.rawSessionId, 'sessionId');
    const lock = getFreezePath(dshHome, id);
    publishingSessions.add(lock);
    try {
      if (ctx) await quiesceSession(ctx, id);
      return await exportJournal(options);
    } finally {
      publishingSessions.delete(lock);
    }
  });
}

async function exportJournal({
  dshHome,
  workspaceRoot = join(dshHome, 'workspace'),
  sessionQuery = null,
  body,
}) {
  const sessionId = assertSafeId(body?.sessionId ?? body?.rawSessionId, 'sessionId');
  const upToSeq =
    body?.upToSeq === undefined || body?.upToSeq === null ? undefined : Number(body.upToSeq);
  if (upToSeq !== undefined && (!Number.isInteger(upToSeq) || upToSeq < 0)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'upToSeq must be a non-negative integer');
  }
  const freezeOperationId =
    typeof body?.freezeOperationId === 'string' && body.freezeOperationId.trim()
      ? assertSafeId(body.freezeOperationId, 'freezeOperationId')
      : '';

  // Optional hint from live sessionQuery without failing if sessionQuery is absent
  let preferredCwd = '';
  if (sessionQuery && typeof sessionQuery.observeSession === 'function') {
    let obs = null;
    try {
      obs = await sessionQuery.observeSession(sessionId);
      if (obs && typeof obs.cwd === 'string') {
        preferredCwd = obs.cwd;
      } else if (obs && typeof obs.session?.cwd === 'string') {
        preferredCwd = obs.session.cwd;
      }
    } catch {
      // Fall back to direct disk scan under <dshHome>/sessions/
    } finally {
      try {
        if (typeof obs?.[Symbol.dispose] === 'function') obs[Symbol.dispose]();
        else if (typeof obs?.dispose === 'function') await obs.dispose();
      } catch {
        // Ignore dispose failure
      }
    }
  }

  const sessionPath = findActiveSessionFileOnDisk(dshHome, sessionId, preferredCwd);
  if (!sessionPath) {
    throw new SandboxPluginError(404, 'SESSION_NOT_FOUND', `Active session ${sessionId} not found on disk`);
  }

  // Enforce exclusive durable freeze per operationId
  const freezePath = getFreezePath(dshHome, sessionId);
  const existingFreeze = readJsonFileIfExists(freezePath);
  if (freezeOperationId && existingFreeze && existingFreeze.freezeOperationId !== freezeOperationId) {
    throw new SandboxPluginError(
      409,
      'SESSION_ALREADY_FROZEN',
      `Session ${sessionId} is already frozen by operation ${existingFreeze.freezeOperationId}`,
    );
  }

  const rawBytes = readFileSync(sessionPath);
  const parsed = parseAndVerifySessionJsonl(rawBytes, { expectedSessionId: sessionId });
  const exportedEvents =
    upToSeq === undefined
      ? parsed.events
      : parsed.events.filter((evt) => evt.seq <= upToSeq);

  // Collect and SHA-256-verify referenced attachments from <dshHome>/attachments/v1/
  const attRefs = new Map();
  for (const evt of exportedEvents) {
    collectAttachmentRefs(evt, attRefs);
  }
  if (attRefs.size > MAX_ATTACHMENT_COUNT) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Referenced attachment count ${attRefs.size} exceeds limit`);
  }

  const attRoot = assertNoSymlinkUnder(dshHome, join(dshHome, 'attachments', 'v1'));
  const attachments = [];
  const blobs = {};
  let totalAttachmentBytes = 0;

  for (const ref of attRefs.values()) {
    const primarySubdir = ref.kind === 'file' ? 'file-objects' : 'objects';
    const secondarySubdir = ref.kind === 'file' ? 'objects' : 'file-objects';
    const primaryPath = assertNoSymlinkUnder(
      dshHome,
      join(attRoot, primarySubdir, ref.sha256.slice(0, 2), ref.sha256),
    );
    const secondaryPath = assertNoSymlinkUnder(
      dshHome,
      join(attRoot, secondarySubdir, ref.sha256.slice(0, 2), ref.sha256),
    );
    const chosenPath = existsSync(primaryPath)
      ? primaryPath
      : (existsSync(secondaryPath) ? secondaryPath : null);
    if (!chosenPath) {
      if (ref.required) throw new SandboxPluginError(422, 'ATTACHMENT_MISSING', 'Referenced attachment unavailable');
      continue;
    }

    const bytes = readFileSync(chosenPath);
    if (bytes.byteLength > MAX_SINGLE_ATTACHMENT_BYTES) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Attachment ${ref.sha256} exceeds single-file limit`);
    }
    totalAttachmentBytes += bytes.byteLength;
    if (totalAttachmentBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Total exported attachment bytes exceed limit');
    }
    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, ref.sha256)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Attachment ${ref.sha256} on disk failed SHA-256 integrity check`,
      );
    }

    blobs[ref.sha256] = bytes.toString('base64');
    attachments.push({
      attachmentId: `att_${ref.sha256.slice(0, 24)}`,
      sha256: ref.sha256,
      kind: ref.kind,
      mediaType: ref.mediaType || (ref.kind === 'image' ? 'image/png' : 'application/octet-stream'),
      bytes: bytes.byteLength,
      ...(ref.width ? { width: ref.width } : {}),
      ...(ref.height ? { height: ref.height } : {}),
      ...(ref.originalName ? { originalName: basename(ref.originalName.replace(/\\/g, '/')) || 'file' } : {}),
      storageMode: 'bundled',
    });
  }

  const canonicalLines = [JSON.stringify(parsed.header), ...exportedEvents.map((e) => JSON.stringify(e))];
  const canonicalBuf = Buffer.from(`${canonicalLines.join('\n')}\n`, 'utf8');
  const { contentDigest: rootDigest } = computeContentDigest(
    sessionId,
    canonicalBuf,
    attachments.map((a) => ({ sha256: a.sha256, kind: a.kind, bytes: a.bytes })),
  );

  const createdAtMs =
    typeof parsed.header.createdAt === 'number' && Number.isFinite(parsed.header.createdAt)
      ? Math.trunc(parsed.header.createdAt)
      : Date.now();
  const lastEventTime =
    exportedEvents.length > 0 &&
    typeof exportedEvents[exportedEvents.length - 1].time === 'number' &&
    Number.isFinite(exportedEvents[exportedEvents.length - 1].time)
      ? Math.trunc(exportedEvents[exportedEvents.length - 1].time)
      : createdAtMs;
  const tailSeq = exportedEvents.length > 0 ? exportedEvents[exportedEvents.length - 1].seq : -1;
  const title = extractTitleFromEvents(exportedEvents);

  const lineage = {
    isSeeded: Boolean(parsed.header.isSeeded),
    delegationDepth:
      typeof parsed.header.delegationDepth === 'number' && Number.isFinite(parsed.header.delegationDepth)
        ? Math.trunc(parsed.header.delegationDepth)
        : 0,
    ...(typeof parsed.header.parentSession === 'string' && parsed.header.parentSession
      ? { parentSessionId: parsed.header.parentSession }
      : {}),
    ...(typeof parsed.header.agentPreset === 'string' && parsed.header.agentPreset
      ? { agentPreset: parsed.header.agentPreset }
      : {}),
  };

  let frozen = Boolean(existingFreeze);
  let activeFreezeOp = existingFreeze?.freezeOperationId || null;
  if (freezeOperationId) {
    atomicWriteFile(
      freezePath,
      JSON.stringify(
        {
          sessionId,
          freezeOperationId,
          frozenAtMs: existingFreeze?.frozenAtMs ?? Date.now(),
          tailSeq,
          rootDigest,
          cwd: parsed.header.cwd,
        },
        null,
        2,
      ),
    );
    frozen = true;
    activeFreezeOp = freezeOperationId;
  }

  let workspaceSnapshot;
  if (body?.includeWorkspace === true) {
    const proj = isProjectWorkspaceDir(workspaceRoot, parsed.header.cwd);
    if (proj.valid) {
      const metaPath = assertNoSymlinkUnder(
        dshHome,
        join(dshHome, WORKSPACE_META_ROOT_DIR, `${proj.slug}.json`),
      );
      const savedMeta = readJsonFileIfExists(metaPath);
      const projectName =
        typeof savedMeta?.projectName === 'string' && savedMeta.projectName.trim()
          ? savedMeta.projectName.trim()
          : proj.slug;
      workspaceSnapshot = packWorkspaceDirectory(proj.resolvedCwd, {
        projectName,
        workspaceSlug: proj.slug,
      });
    }
  }

  return {
    ok: true,
    sessionId,
    rawSessionId: sessionId,
    cwd: parsed.header.cwd,
    title,
    createdAtMs,
    updatedAtMs: Math.max(createdAtMs, lastEventTime),
    lineage,
    tailSeq,
    eventCount: exportedEvents.length,
    attachmentCount: attachments.length,
    rootDigest,
    frozen,
    ...(activeFreezeOp ? { freezeOperationId: activeFreezeOp } : {}),
    events: exportedEvents,
    attachments,
    blobs,
    ...(workspaceSnapshot ? { workspaceSnapshot } : {}),
  };
}

/**
 * Atomically promote a verified staged session into `<dshHome>/sessions/` +
 * `<dshHome>/attachments/v1/`, re-verify via `sessionQuery.observeSession`,
 * record active `leaseEpoch` & `rootDigest`, and clean up staging.
 */
export function handleActivateSession(options) {
  return changeVolume(options.dshHome, () => activateSession(options));
}

async function activateSession({
  dshHome,
  workspaceRoot = join(dshHome, 'workspace'),
  sessionQuery = null,
  body,
}) {
  const operationId = assertSafeId(body?.operationId, 'operationId');
  const rootDigest = normalizeDigest(body?.rootDigest, 'rootDigest');
  if (!rootDigest) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'rootDigest is required');
  }
  const leaseEpoch =
    body?.leaseEpoch === undefined || body?.leaseEpoch === null ? 0 : Number(body.leaseEpoch);
  if (!Number.isInteger(leaseEpoch) || leaseEpoch < 0) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'leaseEpoch must be a non-negative integer');
  }
  const targetInstanceId =
    typeof body?.targetInstanceId === 'string' && body.targetInstanceId.trim()
      ? body.targetInstanceId.trim()
      : '';

  const receiptPath = getReceiptPath(dshHome, operationId);
  const existingReceipt = readJsonFileIfExists(receiptPath);
  if (existingReceipt && existingReceipt.activated && existingReceipt.activationReceipt) {
    if (!sha256EqualHex(existingReceipt.rootDigest, rootDigest)) {
      throw new SandboxPluginError(
        409,
        'IDEMPOTENCY_DIGEST_MISMATCH',
        `operationId ${operationId} was already activated with a different rootDigest`,
      );
    }
    if (targetInstanceId && existingReceipt.targetInstanceId !== targetInstanceId) {
      throw new SandboxPluginError(
        409,
        'IDEMPOTENCY_DIGEST_MISMATCH',
        `operationId ${operationId} was activated for targetInstanceId ${existingReceipt.targetInstanceId}`,
      );
    }
    if (existingReceipt.leaseEpoch !== undefined && existingReceipt.leaseEpoch !== leaseEpoch) {
      throw new SandboxPluginError(
        409,
        'STALE_LEASE_EPOCH',
        `operationId ${operationId} was activated with leaseEpoch ${existingReceipt.leaseEpoch}`,
      );
    }
    const { rawSessionId, cwd } = existingReceipt.activationReceipt;
    const meta = readJsonFileIfExists(getActiveMetaPath(dshHome, rawSessionId));
    if (meta?.operationId !== operationId || meta.leaseEpoch !== leaseEpoch) {
      throw new SandboxPluginError(409, 'STALE_LEASE_EPOCH', 'Session is no longer owned by this operation');
    }
    openRunnerJournal(dshHome, { sessionId: rawSessionId, cwd }, { existingOnly: true });
    await observeSessionStrict(sessionQuery, rawSessionId);
    return { ...existingReceipt.activationReceipt, idempotentReplay: true };
  }

  const stagingDir = getStagingDir(dshHome, operationId);
  const manifestPath = assertNoSymlinkUnder(dshHome, join(stagingDir, 'manifest.json'));
  const manifest = readJsonFileIfExists(manifestPath);
  if (!manifest) {
    throw new SandboxPluginError(404, 'STAGING_NOT_FOUND', `No staging payload found for operationId ${operationId}`);
  }
  if (!sha256EqualHex(manifest.rootDigest, rootDigest)) {
    throw new SandboxPluginError(
      409,
      'IDEMPOTENCY_DIGEST_MISMATCH',
      `Staging rootDigest mismatch for operationId ${operationId}`,
    );
  }
  if (targetInstanceId && manifest.targetInstanceId && manifest.targetInstanceId !== targetInstanceId) {
    throw new SandboxPluginError(
      409,
      'IDEMPOTENCY_DIGEST_MISMATCH',
      `Staging targetInstanceId mismatch for operationId ${operationId}`,
    );
  }

  // Enforce monotonic leaseEpoch per active session
  const activeMetaPath = getActiveMetaPath(dshHome, manifest.rawSessionId);
  const prevActive = readJsonFileIfExists(activeMetaPath);
  if (prevActive && (leaseEpoch < prevActive.leaseEpoch ||
      (leaseEpoch === prevActive.leaseEpoch && prevActive.operationId !== operationId))) {
    throw new SandboxPluginError(
      409,
      'STALE_LEASE_EPOCH',
      `Incoming leaseEpoch ${leaseEpoch} is older than active leaseEpoch ${prevActive.leaseEpoch}`,
    );
  }

  if (existingReceipt?.discarded || !existingReceipt?.staged ||
      existingReceipt.rawSessionId !== manifest.rawSessionId ||
      !sha256EqualHex(existingReceipt.contentDigest, manifest.contentDigest)) {
    throw new SandboxPluginError(409, 'STAGING_NOT_FOUND', 'No verified staging receipt');
  }
  assertSessionWritable(dshHome, manifest.rawSessionId);

  // Re-verify staging artifacts from disk before atomic promotion
  const stagedSessionPath = assertNoSymlinkUnder(dshHome, join(stagingDir, manifest.jsonlRelPath));
  const stagingAttachments = Array.isArray(manifest.attachments) ? manifest.attachments : [];
  const prePromoteCheck = verifySessionDiskArtifacts({
    sessionPath: stagedSessionPath,
    expectedSessionId: manifest.rawSessionId,
    expectedCwd: manifest.cwd,
    attachmentChecks: stagingAttachments.map((att) => ({
      sha256: att.sha256,
      kind: att.kind,
      filePath: assertNoSymlinkUnder(dshHome, join(stagingDir, att.stagedRelPath)),
    })),
  });
  if (!sha256EqualHex(prePromoteCheck.contentDigest, manifest.contentDigest)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Staging artifacts for operationId ${operationId} were modified or corrupted`,
    );
  }

  if (manifest.workspace) {
    const stagingWorkspaceDir = assertNoSymlinkUnder(dshHome, join(stagingDir, 'workspace'));
    verifyWorkspaceFilesOnDisk(stagingWorkspaceDir, manifest.workspace);
    promoteStagedWorkspaceToLive(dshHome, workspaceRoot, stagingWorkspaceDir, manifest.workspace);
  } else if (manifest.botHomeRel) {
    resolveSafeBotHome(dshHome, manifest.botHomeRel);
  } else {
    mkdirSync(assertNoSymlinkUnder(dshHome, manifest.cwd), { recursive: true });
  }

  const finalSessionPath = assertNoSymlinkUnder(dshHome, join(dshHome, manifest.finalSessionRelPath));
  const promotedAttachmentChecks = [];
  const newlyPlacedAttachments = [];
  let sessionBackupPath = null;
  let sessionPublished = false;
  const lock = getFreezePath(dshHome, manifest.rawSessionId);
  publishingSessions.add(lock);

  try {
    // Publish staged attachments into official <dshHome>/attachments/v1/
    for (const att of stagingAttachments) {
      const srcPath = assertNoSymlinkUnder(dshHome, join(stagingDir, att.stagedRelPath));
      const destPath = assertNoSymlinkUnder(dshHome, join(dshHome, att.finalRelPath));
      if (existsSync(destPath)) {
        const existingBytes = readFileSync(destPath);
        if (!sha256EqualHex(sha256Hex(existingBytes), att.sha256)) {
          publishStagedFile(srcPath, destPath);
          newlyPlacedAttachments.push(destPath);
        }
      } else {
        publishStagedFile(srcPath, destPath);
        newlyPlacedAttachments.push(destPath);
      }
      promotedAttachmentChecks.push({
        sha256: att.sha256,
        kind: att.kind,
        filePath: destPath,
      });
    }

    // Back up any pre-existing active session file in case observeSession fails
    if (existsSync(finalSessionPath)) {
      sessionBackupPath = `${finalSessionPath}.bak.${process.pid}.${randomUUID()}`;
      copyFileSync(finalSessionPath, sessionBackupPath);
    }
    publishStagedFile(stagedSessionPath, finalSessionPath);
    sessionPublished = true;

    const postPromoteCheck = verifySessionDiskArtifacts({
      sessionPath: finalSessionPath,
      expectedSessionId: manifest.rawSessionId,
      expectedCwd: manifest.cwd,
      attachmentChecks: promotedAttachmentChecks,
    });
    if (!sha256EqualHex(postPromoteCheck.contentDigest, manifest.contentDigest)) {
      throw new SandboxPluginError(
        500,
        'VERIFICATION_FAILED',
        'Activated session contentDigest mismatch after promotion',
      );
    }

    await observeSessionStrict(sessionQuery, manifest.rawSessionId);

    // Record the exact generation accepted by the new writer.
    atomicWriteFile(
      activeMetaPath,
      JSON.stringify(
        {
          rawSessionId: manifest.rawSessionId,
          operationId,
          leaseEpoch,
          rootDigest,
          contentDigest: manifest.contentDigest,
          cwd: manifest.cwd,
          targetInstanceId: targetInstanceId || manifest.targetInstanceId,
          activatedAtMs: Date.now(),
        },
        null,
        2,
      ),
    );

    const activationReceipt = {
      ok: true,
      verified: true,
      activated: true,
      operationId,
      rawSessionId: manifest.rawSessionId,
      sessionId: manifest.rawSessionId,
      cwd: manifest.cwd,
      leaseEpoch,
      rootDigest,
      ...(manifest.workspace
        ? {
            workspaceSynced: true,
            workspaceDigest: manifest.workspace.workspaceDigest,
            workspaceFileCount: manifest.workspace.fileCount,
          }
        : {}),
    };

    atomicWriteFile(
      receiptPath,
      JSON.stringify(
        {
          ...(existingReceipt || {}),
          operationId,
          rootDigest,
          contentDigest: manifest.contentDigest,
          targetInstanceId: targetInstanceId || manifest.targetInstanceId,
          targetMode: manifest.targetMode || 'cloud-sandbox',
          rawSessionId: manifest.rawSessionId,
          staged: false,
          activated: true,
          discarded: false,
          leaseEpoch,
          receipt: existingReceipt?.receipt ?? {
            ok: true,
            verified: true,
            operationId,
            rawSessionId: manifest.rawSessionId,
            sessionId: manifest.rawSessionId,
            rootDigest,
            targetMode: manifest.targetMode || 'cloud-sandbox',
            targetInstanceId: targetInstanceId || manifest.targetInstanceId,
            cwd: manifest.cwd,
            eventCount: manifest.eventCount,
            attachmentCount: manifest.attachmentCount,
            staged: false,
          },
          activationReceipt,
          updatedAtMs: Date.now(),
        },
        null,
        2,
      ),
    );

    // Cleanup is safe only after the receipt is durable. Failure to remove
    // temporary files must never roll back a committed destination.
    try {
      if (sessionBackupPath) rmSync(sessionBackupPath, { force: true });
      rmSync(stagingDir, { recursive: true, force: true });
    } catch { /* replay can prune committed staging */ }
    return activationReceipt;
  } catch (err) {
    if (sessionBackupPath && existsSync(sessionBackupPath)) {
      try {
        renameSync(sessionBackupPath, finalSessionPath);
      } catch {
        // Ignore rollback failure
      }
    } else if (sessionPublished) {
      try {
        rmSync(finalSessionPath, { force: true });
      } catch {
        // Ignore rollback failure
      }
    }
    for (const p of newlyPlacedAttachments) {
      try {
        rmSync(p, { force: true });
      } catch {
        // Ignore rollback failure
      }
    }
    throw err;
  } finally {
    publishingSessions.delete(lock);
  }
}

/**
 * Clean up terminated staging directory `<dshHome>/.wisle-staging/<operationId>/`
 * without ever touching committed files under `<dshHome>/sessions/`, and optionally
 * remove a matching durable freeze marker.
 */
export function handleDiscardStaging({ dshHome, body }) {
  const rawOperationId = typeof body?.operationId === 'string' ? body.operationId.trim() : '';
  const rawUnfreezeId =
    typeof body?.unfreezeSessionId === 'string' ? body.unfreezeSessionId.trim() : '';
  const expectedFreezeOpId =
    typeof body?.expectedFreezeOperationId === 'string'
      ? body.expectedFreezeOperationId.trim()
      : '';

  if (!rawOperationId && !rawUnfreezeId) {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      'At least one of operationId or unfreezeSessionId is required',
    );
  }

  let operationId = '';
  let stagingRemoved = false;
  let alreadyActivated = false;

  if (rawOperationId) {
    operationId = assertSafeId(rawOperationId, 'operationId');
    const receiptPath = getReceiptPath(dshHome, operationId);
    const existingReceipt = readJsonFileIfExists(receiptPath);
    alreadyActivated = Boolean(existingReceipt?.activated);

    const stagingDir = getStagingDir(dshHome, operationId);
    if (existsSync(stagingDir)) {
      rmSync(stagingDir, { recursive: true, force: true });
      stagingRemoved = true;
    }

    if (existingReceipt && !alreadyActivated) {
      atomicWriteFile(
        receiptPath,
        JSON.stringify(
          {
            ...existingReceipt,
            staged: false,
            discarded: true,
            discardedAtMs: Date.now(),
            updatedAtMs: Date.now(),
          },
          null,
          2,
        ),
      );
    }
  }

  let unfrozen = false;
  let unfreezeSessionId = '';
  if (rawUnfreezeId) {
    unfreezeSessionId = assertSafeId(rawUnfreezeId, 'unfreezeSessionId');
    const freezePath = getFreezePath(dshHome, unfreezeSessionId);
    const existingFreeze = readJsonFileIfExists(freezePath);
    if (existingFreeze) {
      if (
        existingFreeze.freezeOperationId !== (expectedFreezeOpId || operationId)
      ) {
        throw new SandboxPluginError(
          409,
          'FREEZE_OPERATION_MISMATCH',
          `Session ${unfreezeSessionId} is frozen by ${existingFreeze.freezeOperationId}, not ${expectedFreezeOpId}`,
        );
      }
      rmSync(freezePath, { force: true });
      unfrozen = true;
    }
  }

  // Fallback sweep: release any freeze marker owned by this aborted operationId
  // even when caller passed a logical session ID or omitted unfreezeSessionId.
  const matchFreezeOpId = expectedFreezeOpId || operationId;
  if (!unfrozen && matchFreezeOpId) {
    const frozenDir = assertNoSymlinkUnder(dshHome, join(dshHome, FROZEN_ROOT_DIR));
    if (existsSync(frozenDir)) {
      for (const dirent of readdirSync(frozenDir, { withFileTypes: true })) {
        if (!dirent.isFile() || !dirent.name.endsWith('.json')) continue;
        const candidatePath = assertNoSymlinkUnder(frozenDir, join(frozenDir, dirent.name));
        const freezeRec = readJsonFileIfExists(candidatePath);
        if (freezeRec && freezeRec.freezeOperationId === matchFreezeOpId) {
          rmSync(candidatePath, { force: true });
          unfrozen = true;
          if (!unfreezeSessionId && typeof freezeRec.sessionId === 'string') {
            unfreezeSessionId = freezeRec.sessionId;
          }
        }
      }
    }
  }

  return {
    ok: true,
    discarded: true,
    ...(operationId ? { operationId } : {}),
    stagingRemoved,
    alreadyActivated,
    unfrozen,
    ...(unfreezeSessionId ? { unfreezeSessionId } : {}),
  };
}

function getBotFencePath(dshHome, botId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, BOT_FENCES_ROOT_DIR, `${botId}.json`));
}

function getBotStagingDir(dshHome, operationId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, BOT_STAGING_ROOT_DIR, operationId));
}

function getBotReceiptPath(dshHome, operationId) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, BOT_RECEIPTS_ROOT_DIR, `${operationId}.json`));
}

function getWakeClaimPath(dshHome, botId, automationId, slotAt) {
  const claimHash = sha256Hex(Buffer.from(`${botId}\0${automationId}\0${slotAt}`, 'utf8'));
  return assertNoSymlinkUnder(dshHome, join(dshHome, WAKE_CLAIMS_ROOT_DIR, `${claimHash}.json`));
}

function normalizeSafeBotFileRelPath(rawRel) {
  if (typeof rawRel !== 'string') {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Bot file relPath must be a string');
  }
  const trimmed = rawRel.trim();
  if (!trimmed || trimmed.includes('\0') || isAbsolute(trimmed) || /^[A-Za-z]:[\\/]/.test(trimmed)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Unsafe bot file relPath: ${rawRel}`);
  }
  const segments = trimmed.replace(/\\/g, '/').split('/').filter(Boolean);
  if (segments.length === 0 || segments.some((s) => s === '.' || s === '..')) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Path traversal forbidden in bot relPath: ${rawRel}`);
  }
  const normalized = segments.join('/');
  const leaf = segments[segments.length - 1];
  if (
    segments[0] === 'bot-credentials' ||
    FORBIDDEN_BOT_FILE_BASENAMES.has(leaf) ||
    leaf.endsWith('.db') ||
    leaf.endsWith('.db-wal') ||
    leaf.endsWith('.db-shm')
  ) {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      `Forbidden managed bot transfer file: ${normalized}`,
    );
  }
  return { normalized, segments };
}

function computeBotStateDigest(botId, botHomeRel, files) {
  const canonical = JSON.stringify({
    specVersion: 1,
    botId,
    botHomeRel,
    files: [...files]
      .map((f) => ({ relPath: f.relPath, sha256: f.sha256.toLowerCase(), bytes: Number(f.bytes ?? 0) }))
      .sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0)),
  });
  return sha256Hex(Buffer.from(canonical, 'utf8'));
}

function verifyBotFilesOnDisk(rootDir, dshHome, expectedFiles) {
  const verified = [];
  for (const item of expectedFiles) {
    const filePath = assertNoSymlinkUnder(dshHome, join(rootDir, ...item.relPath.split('/')));
    if (!existsSync(filePath)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Missing bot state file on disk: ${item.relPath}`);
    }
    const bytes = readFileSync(filePath);
    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, item.sha256)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Bot state file ${item.relPath} failed SHA-256 verification (expected ${item.sha256}, actual ${actualSha})`,
      );
    }
    verified.push({
      relPath: item.relPath,
      sha256: actualSha,
      bytes: bytes.byteLength,
    });
  }
  return verified;
}

/**
 * Trusted internal wake execution handler (`POST /_wisle/bots/wake-run`):
 * - Enforces monotonic per-bot `leaseEpoch` fencing (`409 STALE_LEASE_EPOCH`)
 * - Atomically claims `(botId, automationId, slotAt)` on disk (`wx`) for cross-epoch deduplication
 * - Invokes registered `wakeRunner` callback at most once per slot
 */
export async function handleBotWakeRun({
  dshHome,
  configuredSpaceId = '',
  wakeRunner = null,
  body,
}) {
  const botId = assertSafeId(body?.botId, 'botId');
  const automationId = assertSafeId(body?.automationId, 'automationId');
  const rawSlotAt =
    typeof body?.slotAt === 'number' && Number.isFinite(body.slotAt)
      ? String(Math.trunc(body.slotAt))
      : (typeof body?.slotAt === 'string' ? body.slotAt.trim() : '');
  if (!rawSlotAt || rawSlotAt.length > 128 || /[\r\n\0]/.test(rawSlotAt)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Valid slotAt is required');
  }
  const leaseEpoch = Number(body?.leaseEpoch);
  if (!Number.isInteger(leaseEpoch) || leaseEpoch < 0) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'leaseEpoch must be a non-negative integer');
  }
  const triggerKind =
    typeof body?.triggerKind === 'string' && body.triggerKind.trim()
      ? body.triggerKind.trim().slice(0, 64)
      : 'cron';

  mkdirSync(dshHome, { recursive: true });

  const fencePath = getBotFencePath(dshHome, botId);
  const currentFence = readJsonFileIfExists(fencePath);
  if (
    currentFence &&
    typeof currentFence.leaseEpoch === 'number' &&
    leaseEpoch < currentFence.leaseEpoch
  ) {
    throw new SandboxPluginError(
      409,
      'STALE_LEASE_EPOCH',
      `Incoming wake leaseEpoch ${leaseEpoch} is older than active leaseEpoch ${currentFence.leaseEpoch}`,
      { currentLeaseEpoch: currentFence.leaseEpoch },
    );
  }

  const claimPath = getWakeClaimPath(dshHome, botId, automationId, rawSlotAt);
  mkdirSync(dirname(claimPath), { recursive: true });
  const claimedAtMs = Date.now();
  const initialClaim = {
    botId,
    automationId,
    slotAt: rawSlotAt,
    claimedByEpoch: leaseEpoch,
    triggerKind,
    claimedAtMs,
    status: 'claimed',
  };

  let claimedExclusively = false;
  try {
    writeFileSync(claimPath, `${JSON.stringify(initialClaim, null, 2)}\n`, {
      encoding: 'utf8',
      flag: 'wx',
    });
    claimedExclusively = true;
  } catch (err) {
    if (!(err && typeof err === 'object' && err.code === 'EEXIST')) {
      throw err;
    }
  }

  if (!claimedExclusively) {
    const existingClaim = readJsonFileIfExists(claimPath) || initialClaim;
    return {
      ok: true,
      executed: false,
      duplicate: true,
      botId,
      automationId,
      slotAt: rawSlotAt,
      leaseEpoch,
      claimedByEpoch: existingClaim.claimedByEpoch ?? leaseEpoch,
      triggerKind: existingClaim.triggerKind ?? triggerKind,
      claimedAtMs: existingClaim.claimedAtMs ?? claimedAtMs,
      ...(existingClaim.executedAtMs ? { executedAtMs: existingClaim.executedAtMs } : {}),
    };
  }

  // Advance durable per-bot fence epoch once accepted
  if (!currentFence || leaseEpoch > currentFence.leaseEpoch) {
    atomicWriteFile(
      fencePath,
      JSON.stringify(
        {
          ...(currentFence || {}),
          botId,
          leaseEpoch,
          updatedAtMs: Date.now(),
        },
        null,
        2,
      ),
    );
  }

  let runnerResult = null;
  let runnerMode = 'recorded';
  try {
    if (typeof wakeRunner === 'function') {
      runnerMode = 'callback';
      runnerResult = await wakeRunner({
        spaceId: configuredSpaceId,
        botId,
        automationId,
        slotAt: rawSlotAt,
        leaseEpoch,
        triggerKind,
      });
    } else if (wakeRunner && typeof wakeRunner.runWake === 'function') {
      runnerMode = 'callback';
      runnerResult = await wakeRunner.runWake({
        spaceId: configuredSpaceId,
        botId,
        automationId,
        slotAt: rawSlotAt,
        leaseEpoch,
        triggerKind,
      });
    }
  } catch (err) {
    atomicWriteFile(
      claimPath,
      JSON.stringify(
        {
          ...initialClaim,
          status: 'failed',
          failedAtMs: Date.now(),
          error: err instanceof Error ? err.message : String(err),
        },
        null,
        2,
      ),
    );
    throw new SandboxPluginError(
      500,
      'WAKE_RUN_FAILED',
      `Wake callback failed for bot ${botId}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const executedAtMs = Date.now();
  atomicWriteFile(
    claimPath,
    JSON.stringify(
      {
        ...initialClaim,
        status: 'executed',
        executedAtMs,
        runnerMode,
        ...(runnerResult !== null && runnerResult !== undefined ? { result: runnerResult } : {}),
      },
      null,
      2,
    ),
  );

  return {
    ok: true,
    executed: true,
    duplicate: false,
    botId,
    automationId,
    slotAt: rawSlotAt,
    leaseEpoch,
    claimedByEpoch: leaseEpoch,
    triggerKind,
    claimedAtMs,
    executedAtMs,
    runnerMode,
    ...(runnerResult !== null && runnerResult !== undefined ? { result: runnerResult } : {}),
  };
}

/**
 * Trusted internal bot state staging (`POST /_wisle/bots/state-stage`):
 * Validates `botHomeRel` containment and per-file SHA-256 into isolated
 * `<dshHome>/.wisle-bot-staging/<operationId>/` without touching live `<botHome>`.
 */
// The existing file-only protocol remains available for older switch clients.
// Portable transfers additionally validate and stage the native Whale domain.
function botDatabase(dshHome) {
  return assertNoSymlinkUnder(dshHome, join(dshHome, 'data', 'bots', 'bots.db'));
}

export async function stageBotTransfer({ dshHome, body }) {
  if (!body.whaleDomain) return handleBotStateStage({ dshHome, body });
  const botId = assertSafeId(body.botId, 'botId');
  const targetSessionId = assertSafeId(body.targetSessionId, 'targetSessionId');
  const { normalizedRel: botHomeRel } = validateSafeBotHomeRel(dshHome, body.botHomeRel, { createDir: false });
  botDatabase(dshHome);
  const { verifyDomain } = await import('./bot-domain.mjs');
  const domain = { ...body.whaleDomain, files: body.files.map((entry) => ({
    ...entry, bytes: Buffer.byteLength(entry.contentBase64, 'base64'),
  })) };
  verifyDomain({ dshHome, botId, targetSessionId, botHomeRel, domain, leaseEpoch: body.leaseEpoch });
  return handleBotStateStage({ dshHome, body });
}

export async function exportBotTransfer({ dshHome, body }) {
  if (!body.portable) return handleBotStateExport({ dshHome, body });
  const botId = assertSafeId(body.botId, 'botId');
  const operationId = assertSafeId(body.operationId, 'operationId');
  const { normalizedRel: botHomeRel } = validateSafeBotHomeRel(dshHome, body.botHomeRel, { createDir: false });
  if (!existsSync(botDatabase(dshHome))) throw new SandboxPluginError(404, 'BOT_MISSING', 'Missing Whale database');
  const { freeze } = await import('./bot-domain.mjs');
  const domain = await freeze({ dshHome, botId, operationId, botHomeRel, expectedLeaseEpoch: body.expectedLeaseEpoch });
  return {
    ok: true, botId, botHomeRel, operationId, leaseEpoch: domain.sourceEpoch,
    botStateDigest: domain.botStateDigest, fileCount: domain.files.length, files: domain.files,
    whaleDomain: { ...domain, files: undefined },
  };
}

export function discardTransfer(options) {
  return changeVolume(options.dshHome, () => releaseTransfer(options));
}

async function releaseTransfer({ dshHome, body }) {
  if (body.operationId) {
    const op = assertSafeId(body.operationId, 'operationId');
    const path = getBotReceiptPath(dshHome, op);
    const receipt = readJsonFileIfExists(path);
    if (!receipt?.activated) {
      rmSync(getBotStagingDir(dshHome, op), { recursive: true, force: true });
      if (receipt) rmSync(path, { force: true });
    }
    if (existsSync(botDatabase(dshHome))) {
      const { unfreeze } = await import('./bot-domain.mjs');
      await unfreeze(dshHome, op);
    }
  }
  return handleDiscardStaging({ dshHome, body });
}

export function handleBotStateStage({ dshHome, body }) {
  const operationId = assertSafeId(body?.operationId, 'operationId');
  const botId = assertSafeId(body?.botId, 'botId');
  const { normalizedRel: botHomeRel, targetDir: botHomeDir } = validateSafeBotHomeRel(
    dshHome,
    body?.botHomeRel,
    { createDir: false },
  );
  const requestedRootDigest = normalizeDigest(body?.rootDigest, 'rootDigest');
  const leaseEpoch =
    body?.leaseEpoch === undefined || body?.leaseEpoch === null
      ? undefined
      : Number(body.leaseEpoch);
  if (leaseEpoch !== undefined && (!Number.isInteger(leaseEpoch) || leaseEpoch < 0)) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'leaseEpoch must be a non-negative integer');
  }
  const rawFiles = Array.isArray(body?.files) ? body.files : null;
  if (!rawFiles) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'files array is required');
  }

  const preparedFiles = [];
  const seenRelPaths = new Set();
  let totalBytes = 0;
  for (const item of rawFiles) {
    const { normalized } = normalizeSafeBotFileRelPath(item?.relPath);
    if (seenRelPaths.has(normalized)) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Duplicate bot file relPath: ${normalized}`);
    }
    seenRelPaths.add(normalized);

    const declaredSha = typeof item?.sha256 === 'string' ? item.sha256.trim().toLowerCase() : '';
    if (!SHA256_HEX_RE.test(declaredSha)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Invalid sha256 for ${normalized}`);
    }
    if (typeof item?.contentBase64 !== 'string') {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', `Missing contentBase64 for ${normalized}`);
    }
    const bytes = Buffer.from(item.contentBase64, 'base64');
    if (bytes.byteLength > MAX_SINGLE_ATTACHMENT_BYTES) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Bot file ${normalized} exceeds single-file limit`);
    }
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
      throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Total staged bot files exceed limit');
    }
    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, declaredSha)) {
      throw new SandboxPluginError(
        422,
        'VERIFICATION_FAILED',
        `Bot file ${normalized} failed SHA-256 verification`,
      );
    }
    preparedFiles.push({
      relPath: normalized,
      sha256: declaredSha,
      bytes,
      sizeBytes: bytes.byteLength,
    });
  }

  const contentDigest = computeBotStateDigest(
    botId,
    botHomeRel,
    preparedFiles.map((f) => ({ relPath: f.relPath, sha256: f.sha256, bytes: f.sizeBytes })),
  );
  const effectiveRootDigest = requestedRootDigest || contentDigest;

  mkdirSync(dshHome, { recursive: true });
  const receiptPath = getBotReceiptPath(dshHome, operationId);
  const existingReceipt = readJsonFileIfExists(receiptPath);
  if (existingReceipt && existingReceipt.operationId === operationId) {
    if (!sha256EqualHex(existingReceipt.rootDigest, effectiveRootDigest)) {
      throw new SandboxPluginError(
        409,
        'IDEMPOTENCY_DIGEST_MISMATCH',
        `Bot state operationId ${operationId} already recorded with a different rootDigest`,
      );
    }
    if (existingReceipt.botId !== botId || existingReceipt.botHomeRel !== botHomeRel ||
        existingReceipt.receipt?.domainDigest !== body.whaleDomain?.botStateDigest ||
        existingReceipt.contentDigest !== contentDigest) {
      throw new SandboxPluginError(
        409,
        'IDEMPOTENCY_DIGEST_MISMATCH',
        `Bot state operationId ${operationId} target bot/home mismatch`,
      );
    }
    return {
      ...existingReceipt.receipt,
      idempotentReplay: true,
    };
  }

  const stagingDir = getBotStagingDir(dshHome, operationId);
  const payloadDir = assertNoSymlinkUnder(dshHome, join(stagingDir, 'payload'));
  try {
    mkdirSync(payloadDir, { recursive: true });
    for (const file of preparedFiles) {
      const destPath = assertNoSymlinkUnder(dshHome, join(payloadDir, ...file.relPath.split('/')));
      atomicWriteFile(destPath, file.bytes);
    }

    const diskVerified = verifyBotFilesOnDisk(
      payloadDir,
      dshHome,
      preparedFiles.map((f) => ({ relPath: f.relPath, sha256: f.sha256 })),
    );
    const verifiedDigest = computeBotStateDigest(botId, botHomeRel, diskVerified);
    if (!sha256EqualHex(verifiedDigest, contentDigest)) {
      throw new SandboxPluginError(422, 'VERIFICATION_FAILED', 'Staged bot state contentDigest mismatch');
    }

    const receipt = {
      ok: true,
      verified: true,
      staged: true,
      operationId,
      botId,
      botHomeRel,
      botHomeDir,
      rootDigest: effectiveRootDigest,
      contentDigest: verifiedDigest,
      ...(body.whaleDomain ? { domainDigest: body.whaleDomain.botStateDigest } : {}),
      fileCount: diskVerified.length,
    };

    atomicWriteFile(
      assertNoSymlinkUnder(dshHome, join(stagingDir, 'manifest.json')),
      JSON.stringify(
        {
          specVersion: 1,
          operationId,
          botId,
          botHomeRel,
          botHomeDir,
          rootDigest: effectiveRootDigest,
          contentDigest: verifiedDigest,
          ...(leaseEpoch !== undefined ? { leaseEpoch } : {}),
          files: diskVerified,
          ...(body.whaleDomain ? { whaleDomain: body.whaleDomain, targetSessionId: body.targetSessionId } : {}),
          createdAtMs: Date.now(),
        },
        null,
        2,
      ),
    );
    atomicWriteFile(
      receiptPath,
      JSON.stringify(
        {
          operationId,
          botId,
          botHomeRel,
          rootDigest: effectiveRootDigest,
          contentDigest: verifiedDigest,
          staged: true,
          activated: false,
          receipt,
          updatedAtMs: Date.now(),
        },
        null,
        2,
      ),
    );

    return receipt;
  } catch (err) {
    try {
      rmSync(stagingDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }
}

/**
 * Trusted internal bot state activation (`POST /_wisle/bots/state-activate`):
 * Re-verifies staged bot files from disk, enforces monotonic `leaseEpoch`,
 * atomically promotes files into `<dshHome>/<botHomeRel>`, updates durable fence,
 * and cleans up staging.
 */
export function handleBotStateActivate({ dshHome, body, spaceId = process.env.WISLE_SPACE_ID }) {
  const operationId = assertSafeId(body?.operationId, 'operationId');
  const rootDigest = normalizeDigest(body?.rootDigest, 'rootDigest');
  if (!rootDigest) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'rootDigest is required');
  }
  const leaseEpoch = Number(body?.leaseEpoch);
  if (!Number.isInteger(leaseEpoch) || leaseEpoch < 0) {
    throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'leaseEpoch must be a non-negative integer');
  }
  const requestedBotId =
    typeof body?.botId === 'string' && body.botId.trim()
      ? assertSafeId(body.botId, 'botId')
      : '';

  const receiptPath = getBotReceiptPath(dshHome, operationId);
  const existingReceipt = readJsonFileIfExists(receiptPath);
  if (existingReceipt && existingReceipt.activated && existingReceipt.activationReceipt) {
    if (!sha256EqualHex(existingReceipt.rootDigest, rootDigest)) {
      throw new SandboxPluginError(
        409,
        'IDEMPOTENCY_DIGEST_MISMATCH',
        `Bot state operationId ${operationId} already activated with different rootDigest`,
      );
    }
    if (existingReceipt.leaseEpoch !== undefined && existingReceipt.leaseEpoch !== leaseEpoch) {
      throw new SandboxPluginError(
        409,
        'STALE_LEASE_EPOCH',
        `Bot state operationId ${operationId} already activated with leaseEpoch ${existingReceipt.leaseEpoch}`,
      );
    }
    return {
      ...existingReceipt.activationReceipt,
      idempotentReplay: true,
    };
  }

  const stagingDir = getBotStagingDir(dshHome, operationId);
  const manifest = readJsonFileIfExists(
    assertNoSymlinkUnder(dshHome, join(stagingDir, 'manifest.json')),
  );
  if (!manifest) {
    throw new SandboxPluginError(
      404,
      'STAGING_NOT_FOUND',
      `No staged bot state found for operationId ${operationId}`,
    );
  }
  if (!sha256EqualHex(manifest.rootDigest, rootDigest)) {
    throw new SandboxPluginError(
      409,
      'IDEMPOTENCY_DIGEST_MISMATCH',
      `Staged bot state rootDigest mismatch for operationId ${operationId}`,
    );
  }
  if (requestedBotId && manifest.botId !== requestedBotId) {
    throw new SandboxPluginError(
      409,
      'IDEMPOTENCY_DIGEST_MISMATCH',
      `Staged bot state botId mismatch for operationId ${operationId}`,
    );
  }

  const fencePath = getBotFencePath(dshHome, manifest.botId);
  const prevFence = readJsonFileIfExists(fencePath);
  if (prevFence && typeof prevFence.leaseEpoch === 'number' && leaseEpoch < prevFence.leaseEpoch) {
    throw new SandboxPluginError(
      409,
      'STALE_LEASE_EPOCH',
      `Incoming leaseEpoch ${leaseEpoch} is older than active bot leaseEpoch ${prevFence.leaseEpoch}`,
      { currentLeaseEpoch: prevFence.leaseEpoch },
    );
  }

  const { normalizedRel: botHomeRel, targetDir: botHomeDir } = validateSafeBotHomeRel(
    dshHome,
    manifest.botHomeRel,
    { createDir: false },
  );
  const payloadDir = assertNoSymlinkUnder(dshHome, join(stagingDir, 'payload'));
  const expectedFiles = Array.isArray(manifest.files) ? manifest.files : [];
  const preCheck = verifyBotFilesOnDisk(payloadDir, dshHome, expectedFiles);
  const preDigest = computeBotStateDigest(manifest.botId, botHomeRel, preCheck);
  if (!sha256EqualHex(preDigest, manifest.contentDigest)) {
    throw new SandboxPluginError(
      422,
      'VERIFICATION_FAILED',
      `Staged bot state files for operationId ${operationId} failed integrity verification`,
    );
  }

  function completeActivation(postCheck) {
    atomicWriteFile(
      fencePath,
      JSON.stringify(
        {
          botId: manifest.botId,
          botHomeRel,
          operationId,
          leaseEpoch,
          rootDigest,
          contentDigest: manifest.contentDigest,
          activatedAtMs: Date.now(),
          updatedAtMs: Date.now(),
        },
        null,
        2,
      ),
    );



    const activationReceipt = {
      ok: true,
      verified: true,
      activated: true,
      operationId,
      botId: manifest.botId,
      botHomeRel,
      botHomeDir,
      leaseEpoch,
      rootDigest,
      fileCount: postCheck.length,
      ...(manifest.whaleDomain ? { domainDigest: manifest.whaleDomain.botStateDigest } : {}),
    };

    atomicWriteFile(
      receiptPath,
      JSON.stringify(
        {
          ...(existingReceipt || {}),
          operationId,
          botId: manifest.botId,
          botHomeRel,
          rootDigest,
          contentDigest: manifest.contentDigest,
          staged: false,
          activated: true,
          leaseEpoch,
          activationReceipt,
          updatedAtMs: Date.now(),
        },
        null,
        2,
      ),
    );

    rmSync(stagingDir, { recursive: true, force: true });
    return activationReceipt;
  }

  if (manifest.whaleDomain) {
    if (manifest.leaseEpoch !== leaseEpoch || !spaceId ||
        existingReceipt?.receipt?.domainDigest !== manifest.whaleDomain.botStateDigest) {
      throw new SandboxPluginError(409, 'BOT_STATE_INVALID', 'Bot activation identity mismatch');
    }
    botDatabase(dshHome);
    const domain = { ...manifest.whaleDomain, files: preCheck.map((entry) => ({
      ...entry,
      contentBase64: readFileSync(assertNoSymlinkUnder(dshHome, join(payloadDir, entry.relPath))).toString('base64'),
    })) };
    return import('./bot-domain.mjs').then(async ({ activate }) => {
      await activate({ dshHome, manifest, domain, spaceId });
      return completeActivation(verifyBotFilesOnDisk(botHomeDir, dshHome, preCheck));
    });
  }

  mkdirSync(botHomeDir, { recursive: true });
  const backups = [];
  const newlyCreated = [];
  try {
    for (const file of preCheck) {
      const srcPath = assertNoSymlinkUnder(dshHome, join(payloadDir, ...file.relPath.split('/')));
      const destPath = assertNoSymlinkUnder(dshHome, join(botHomeDir, ...file.relPath.split('/')));
      if (existsSync(destPath)) {
        const bakPath = `${destPath}.bak.${process.pid}.${randomUUID()}`;
        copyFileSync(destPath, bakPath);
        backups.push({ destPath, bakPath });
      } else {
        newlyCreated.push(destPath);
      }
      publishStagedFile(srcPath, destPath);
    }

    const postCheck = verifyBotFilesOnDisk(botHomeDir, dshHome, preCheck);
    const postDigest = computeBotStateDigest(manifest.botId, botHomeRel, postCheck);
    if (!sha256EqualHex(postDigest, manifest.contentDigest)) {
      throw new SandboxPluginError(
        500,
        'VERIFICATION_FAILED',
        'Activated bot state files failed post-promotion integrity verification',
      );
    }

    for (const { bakPath } of backups) {
      try {
        rmSync(bakPath, { force: true });
      } catch {
        // Ignore backup cleanup error
      }
    }

    return completeActivation(postCheck);
  } catch (err) {
    for (const createdPath of newlyCreated) {
      try {
        rmSync(createdPath, { force: true });
      } catch {
        // Ignore rollback failure
      }
    }
    for (const { destPath, bakPath } of backups) {
      try {
        if (existsSync(bakPath)) {
          renameSync(bakPath, destPath);
        }
      } catch {
        // Ignore rollback failure
      }
    }
    throw err;
  }
}

/**
 * Trusted internal bot state export (`POST /_wisle/bots/state-export`):
 * Reads latest whitelisted managed files under `<dshHome>/<botHomeRel>`,
 * strictly excluding SQLite files, credentials, and host-projected configs,
 * computes per-file SHA-256 and `botStateDigest`, and returns base64 payloads.
 */
export function handleBotStateExport({ dshHome, body }) {
  const botId = assertSafeId(body?.botId, 'botId');
  const { normalizedRel: botHomeRel, targetDir: botHomeDir } = validateSafeBotHomeRel(
    dshHome,
    body?.botHomeRel,
    { createDir: false },
  );
  const operationId =
    typeof body?.operationId === 'string' && body.operationId.trim()
      ? assertSafeId(body.operationId, 'operationId')
      : '';
  const expectedLeaseEpoch =
    body?.expectedLeaseEpoch === undefined || body?.expectedLeaseEpoch === null
      ? undefined
      : Number(body.expectedLeaseEpoch);
  if (
    expectedLeaseEpoch !== undefined &&
    (!Number.isInteger(expectedLeaseEpoch) || expectedLeaseEpoch < 0)
  ) {
    throw new SandboxPluginError(
      400,
      'VALIDATION_ERROR',
      'expectedLeaseEpoch must be a non-negative integer',
    );
  }

  const fence = readJsonFileIfExists(getBotFencePath(dshHome, botId));
  if (
    expectedLeaseEpoch !== undefined &&
    fence &&
    typeof fence.leaseEpoch === 'number' &&
    expectedLeaseEpoch < fence.leaseEpoch
  ) {
    throw new SandboxPluginError(
      409,
      'STALE_LEASE_EPOCH',
      `expectedLeaseEpoch ${expectedLeaseEpoch} is older than active bot leaseEpoch ${fence.leaseEpoch}`,
      { currentLeaseEpoch: fence.leaseEpoch },
    );
  }

  if (!existsSync(botHomeDir)) {
    throw new SandboxPluginError(
      404,
      'BOT_HOME_NOT_FOUND',
      `Bot home directory not found at ${botHomeRel}`,
    );
  }

  const collected = [];
  let totalBytes = 0;
  const stack = [botHomeDir];
  while (stack.length > 0) {
    const dir = stack.pop();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink() || entry.name.startsWith('.')) continue;
      const fullPath = assertNoSymlinkUnder(dshHome, join(dir, entry.name));
      const relPath = relative(botHomeDir, fullPath).split(sep).join('/');
      if (entry.isDirectory()) {
        if (
          relPath === 'skills' ||
          relPath.startsWith('skills/') ||
          relPath === 'memory' ||
          relPath === 'memory/journal' ||
          relPath === 'reports' ||
          relPath.startsWith('reports/') ||
          relPath === 'decisions'
        ) {
          stack.push(fullPath);
        }
        continue;
      }
      if (!entry.isFile() || !isAllowedWhaleExportRelPath(relPath)) continue;

      const bytes = readFileSync(fullPath);
      if (bytes.byteLength > MAX_SINGLE_ATTACHMENT_BYTES) {
        throw new SandboxPluginError(400, 'VALIDATION_ERROR', `Bot file ${relPath} exceeds single-file limit`);
      }
      totalBytes += bytes.byteLength;
      if (totalBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
        throw new SandboxPluginError(400, 'VALIDATION_ERROR', 'Total exported bot files exceed limit');
      }
      const sha256 = sha256Hex(bytes);
      collected.push({
        relPath,
        sha256,
        bytes: bytes.byteLength,
        contentBase64: bytes.toString('base64'),
      });
    }
  }

  collected.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  const botStateDigest = computeBotStateDigest(
    botId,
    botHomeRel,
    collected.map((f) => ({ relPath: f.relPath, sha256: f.sha256, bytes: f.bytes })),
  );

  return {
    ok: true,
    botId,
    botHomeRel,
    ...(operationId ? { operationId } : {}),
    ...(fence && typeof fence.leaseEpoch === 'number' ? { leaseEpoch: fence.leaseEpoch } : {}),
    botStateDigest,
    fileCount: collected.length,
    files: collected,
  };
}

function sendErrorResponse(res, err, fallbackMessage) {
  if (err instanceof SandboxPluginError) {
    sendJson(res, err.status, {
      ok: false,
      code: err.code,
      error: err.message,
      ...(err.extra || {}),
    });
    return;
  }
  sendJson(res, 400, {
    ok: false,
    code: 'SANDBOX_OPERATION_FAILED',
    error: err instanceof Error ? err.message : fallbackMessage,
  });
}

async function runGit(cwd, args) {
  const res = await execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    timeout: 15_000,
    windowsHide: true,
  });
  return res.stdout ?? '';
}

async function executeWorkspaceGitAction(workspaceRoot, body) {
  const action = String(body?.action || '');
  const cwd = containWorkspaceCwd(workspaceRoot, body?.cwd);
  const payload = body?.payload && typeof body.payload === 'object' ? body.payload : {};

  if (!existsSync(join(cwd, '.git')) && action !== 'git-init') {
    if (action === 'git-status' || action === 'git-fetch-status' || action === 'git-status-entries') {
      return { isRepo: false, branch: null, dirty: false, entries: [] };
    }
    if (action === 'git-branch-list') {
      return { isRepo: false, current: null, branches: [] };
    }
    if (action === 'git-diff') {
      return { isRepo: false, diff: '' };
    }
  }

  switch (action) {
    case 'git-init': {
      await runGit(cwd, ['init']);
      return { ok: true, cwd };
    }
    case 'git-status':
    case 'git-fetch-status':
    case 'git-status-entries': {
      const out = await runGit(cwd, ['status', '--porcelain=v1', '-b']);
      const lines = out.split(/\r?\n/).filter(Boolean);
      const header = lines[0]?.startsWith('## ') ? lines[0].slice(3) : '';
      const branch = header.split('...')[0]?.trim() || 'HEAD';
      const entries = lines
        .slice(header ? 1 : 0)
        .map((line) => ({ code: line.slice(0, 2), path: line.slice(3).trim() }));
      return { isRepo: true, branch, dirty: entries.length > 0, entries };
    }
    case 'git-diff': {
      const args = ['diff'];
      if (payload.staged) args.push('--cached');
      if (typeof payload.path === 'string' && payload.path) args.push('--', payload.path);
      const diff = await runGit(cwd, args);
      return { isRepo: true, diff };
    }
    case 'git-branch-list': {
      const out = await runGit(cwd, ['branch', '--format=%(HEAD)|%(refname:short)']);
      const rows = out.split(/\r?\n/).filter(Boolean);
      const branches = rows.map((line) => {
        const [head, ...rest] = line.split('|');
        const name = rest.join('|');
        return { name, current: head.trim() === '*' };
      });
      const current = branches.find((b) => b.current)?.name ?? null;
      return { isRepo: true, current, branches };
    }
    case 'git-switch-branch': {
      const branch = String(payload.branch || '').trim();
      if (!branch) throw new Error('branch is required');
      await runGit(cwd, ['checkout', branch]);
      return { ok: true, branch };
    }
    case 'git-create-branch': {
      const branch = String(payload.branch || '').trim();
      if (!branch) throw new Error('branch is required');
      await runGit(cwd, ['checkout', '-b', branch]);
      return { ok: true, branch };
    }
    case 'git-stage-patch': {
      const targetPath = typeof payload.path === 'string' && payload.path ? payload.path : '.';
      await runGit(cwd, ['add', '--', targetPath]);
      return { ok: true };
    }
    case 'git-unstage-patch': {
      const targetPath = typeof payload.path === 'string' && payload.path ? payload.path : '.';
      await runGit(cwd, ['reset', 'HEAD', '--', targetPath]);
      return { ok: true };
    }
    case 'git-commit': {
      const message = String(payload.message || '').trim();
      if (!message) throw new Error('commit message is required');
      await runGit(cwd, ['commit', '-m', message]);
      return { ok: true };
    }
    default:
      throw new Error(`Unsupported git action: ${action}`);
  }
}

export const name = 'wisle-sandbox-plugin';
export const inject = ['webServer', 'connection', 'connection.authentication'];

export async function apply(ctx, applyOptions = {}) {
  const vendorDir = process.env.WISLE_VENDOR_DIR || '/opt/wisle/vendor';
  const dshHome = process.env.DSH_HOME || '/home/wisle/.dsh';
  const workspaceRoot = join(dshHome, 'workspace');
  const configuredSpaceId = (process.env.WISLE_SPACE_ID || '').trim();
  const configuredInternalToken = (process.env.WISLE_SANDBOX_INTERNAL_TOKEN || '').trim();
  const allowInsecureInternalAuth = process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH === '1';
  const rpcManifestPath = typeof applyOptions?.rpcManifestPath === 'string' && applyOptions.rpcManifestPath.trim()
    ? applyOptions.rpcManifestPath.trim()
    : undefined;

  installSessionGuard(ctx, dshHome);
  const prepareStop = trackPromptPublication(ctx);
  const [credMod, toolsMod, agentToolsMod, secretMod] = await Promise.all([
    import(readVendorModule(vendorDir, 'dsh-cloud/lib/cloud-credential-decorator.js')),
    import(readVendorModule(vendorDir, 'dsh-cloud/lib/remote-device-tools.js')),
    import(readVendorModule(vendorDir, 'dsh-cloud/lib/device-agent-tools.js')),
    import(readVendorModule(vendorDir, 'dsh-shared/lib/internal-secret.mjs')),
  ]);

  let resolvedDefineTool = typeof applyOptions?.defineTool === 'function' ? applyOptions.defineTool : null;
  if (!resolvedDefineTool) {
    try {
      const req = createRequire(import.meta.url);
      const dshToolsMod = req('@deepseek-ai/dsh-tools');
      if (typeof dshToolsMod?.defineTool === 'function') {
        resolvedDefineTool = dshToolsMod.defineTool;
      }
    } catch {
      // Fallback to remote-device-tools resolver
    }
  }

  let ResolvedLlmError = null;
  try {
    let llmMod;
    if (typeof applyOptions?.importLlmModule === 'function') {
      llmMod = await applyOptions.importLlmModule();
    } else {
      try {
        llmMod = await import('@deepseek-ai/dsh-llm');
      } catch {
        const harnessRoot = process.env.DSH_HARNESS_ROOT || '/opt/wisle/harness';
        const harnessReq = createRequire(join(harnessRoot, 'package.json'));
        const resolvedPath = harnessReq.resolve('@deepseek-ai/dsh-llm');
        llmMod = await import(pathToFileURL(resolvedPath).href);
      }
    }
    if (typeof llmMod?.LlmError === 'function') {
      ResolvedLlmError = llmMod.LlmError;
    }
  } catch {
    // Package is optional outside the sandbox container image; omit onMiss when unavailable
  }

  const bootstrapState = {
    bootstrappedAt: null,
    controlUrl: (process.env.WISLE_CLOUD_CONTROL_URL || '').trim(),
    spaceId: configuredSpaceId,
    credActive: false,
    toolsActive: false,
    toolNames: [],
  };

  let credHandle = null;
  let toolsHandle = null;
  let agentToolsHandle = null;

  const ownerPeer = ctx.connection.createPeer({ principal: { kind: 'owner' } });
  const unregisterAuth = ctx.connection.authentication.register({
    authenticate() {
      return ownerPeer;
    },
  });

  function guardInternalRoute(req, res) {
    const authResult = verifySandboxInternalAuth(req, {
      internalToken: configuredInternalToken,
      spaceId: configuredSpaceId,
      allowInsecure: allowInsecureInternalAuth,
    });
    if (!authResult.ok) {
      sendJson(res, authResult.status, {
        ok: false,
        code: authResult.code,
        error: authResult.error,
      });
      return null;
    }
    return authResult;
  }

  function readLiveWisleToolNames() {
    const toolsSvc = ctx.get('tools');
    if (!toolsSvc) {
      return bootstrapState.toolNames;
    }
    try {
      let allNames = null;
      if (typeof toolsSvc.visible === 'function') {
        const visibleMap = toolsSvc.visible();
        if (visibleMap && typeof visibleMap.keys === 'function') {
          allNames = [...visibleMap.keys()].map((entry) => String(entry || ''));
        }
      }
      if (!allNames && typeof toolsSvc.names === 'function') {
        const result = toolsSvc.names();
        const known = result?.known ?? result;
        if (known && typeof known[Symbol.iterator] === 'function') {
          allNames = [...known].map((entry) => String(entry || ''));
        }
      }
      if (!allNames && typeof toolsSvc.definitions === 'function') {
        allNames = toolsSvc.definitions().map((def) => String(def?.name || ''));
      }
      if (!allNames) {
        return bootstrapState.toolNames;
      }
      return allNames.filter((toolName) => toolName.startsWith('wisle_')).sort();
    } catch {
      return bootstrapState.toolNames;
    }
  }

  // The Gateway service exists during Host setup, but its WebSocket route
  // is installed only at appReady. Share the launcher's commit boundary so
  // the very first subscription after /healthz can connect.
  const launcher = ctx.get('appReady');
  let gatewayReady = !launcher;
  const cancelReady = launcher?.onReady(() => { gatewayReady = true; });

  function readCoreServicesReady() {
    const keys = [
      'tools',
      'credentials',
      'sessionController',
      'workspaceController',
      'credentialsController',
      'typertGateway',
    ];
    const readyServices = { gatewayReady };
    for (const key of keys) {
      readyServices[key] = Boolean(ctx.get(key));
    }
    return readyServices;
  }

  const unregisterHealthz = ctx.webServer.register({
    kind: 'exact',
    path: '/healthz',
    auth: 'anonymous',
    handler(_req, res) {
      const readyServices = readCoreServicesReady();
      const ready = Object.values(readyServices).every(Boolean);
      const liveToolNames = readLiveWisleToolNames();
      const rpcHealth = readRpcHealthInfoSync(rpcManifestPath);
      sendJson(res, ready ? 200 : 503, {
        ok: ready,
        ready,
        readyServices,
        mode: 'cloud_sandbox',
        engine: 'deepseek-harness',
        spaceId: bootstrapState.spaceId || configuredSpaceId,
        dshHome,
        uid: typeof process.getuid === 'function' ? process.getuid() : null,
        sessionRpc: rpcHealth.sessionRpc,
        rpcManifest: rpcHealth.manifestInfo,
        internalAuthConfigured: Boolean(configuredInternalToken),
        bootstrapped: Boolean(bootstrapState.bootstrappedAt),
        bootstrappedAt: bootstrapState.bootstrappedAt,
        credActive: bootstrapState.credActive,
        toolsActive: bootstrapState.toolsActive,
        toolCount: liveToolNames.length,
        toolNames: liveToolNames,
      });
    },
  });

  const unregisterBootstrap = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/bootstrap',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      const controlToken = typeof body?.controlToken === 'string' ? body.controlToken.trim() : '';
      const rawControlUrl = typeof body?.controlUrl === 'string' ? body.controlUrl.trim() : '';
      const controlUrl = rawControlUrl.replace(/\/+$/, '');
      const targetSpaceId =
        (typeof body?.spaceId === 'string' && body.spaceId.trim()) ||
        configuredSpaceId ||
        auth.headerSpaceId;

      if (!controlToken) {
        sendJson(res, 400, { ok: false, error: 'controlToken is required' });
        return;
      }
      if (!controlUrl || !/^https?:\/\//i.test(controlUrl)) {
        sendJson(res, 400, { ok: false, error: 'Valid http(s) controlUrl is required' });
        return;
      }
      if (configuredSpaceId && targetSpaceId !== configuredSpaceId) {
        sendJson(res, 403, { ok: false, code: 'SPACE_ID_MISMATCH', error: 'Body spaceId does not match container WISLE_SPACE_ID' });
        return;
      }

      credHandle?.dispose?.();
      toolsHandle?.dispose?.();
      agentToolsHandle?.dispose?.();
      credHandle = null;
      toolsHandle = null;
      agentToolsHandle = null;

      secretMod.storeInternalSecrets([
        ['DSH_DESKTOP_INSTALL_TOKEN', controlToken],
        ['WISLE_CLOUD_CONTROL_TOKEN', controlToken],
      ]);

      const onMiss = ResolvedLlmError
        ? ({ data }) => {
            const reasonMsg = typeof data?.reason?.message === 'string' ? data.reason.message.trim() : '';
            if (reasonMsg) {
              throw new ResolvedLlmError(reasonMsg, 'MISSING_CREDENTIAL');
            }
          }
        : undefined;

      credHandle = credMod.registerCloudCredentialDecorator(ctx, {
        token: controlToken,
        env: {
          ...process.env,
          DSH_DESKTOP_INSTALL_URL: `${controlUrl}/api/v1/runner`,
        },
        ...(onMiss ? { onMiss } : {}),
      });

      const sharedToolEnv = {
        ...process.env,
        WISLE_RUNNER_ISOLATED: '1',
        WISLE_CLOUD_CONTROL_URL: controlUrl,
        WISLE_SPACE_ID: targetSpaceId,
        DSH_HARNESS_ROOT: process.env.DSH_HARNESS_ROOT || '/opt/wisle/harness',
        NODE_PATH: process.env.NODE_PATH || '/opt/wisle/harness/node_modules',
      };
      toolsHandle = toolsMod.registerRemoteDeviceTools(ctx, {
        token: controlToken,
        env: sharedToolEnv,
        ...(resolvedDefineTool ? { defineTool: resolvedDefineTool } : {}),
      });
      agentToolsHandle = agentToolsMod.registerDeviceAgentTools(ctx, {
        token: controlToken,
        env: sharedToolEnv,
        ...(resolvedDefineTool ? { defineTool: resolvedDefineTool } : {}),
      });

      const [toolsReady, agentToolsReady] = await Promise.all([
        Promise.race([
          toolsHandle.ready.catch(() => false),
          new Promise((resolveTimeout) => {
            setTimeout(() => resolveTimeout(false), 5000).unref();
          }),
        ]),
        Promise.race([
          agentToolsHandle.ready.catch(() => false),
          new Promise((resolveTimeout) => {
            setTimeout(() => resolveTimeout(false), 5000).unref();
          }),
        ]),
      ]);
      const liveToolNames = readLiveWisleToolNames();

      bootstrapState.bootstrappedAt = Date.now();
      bootstrapState.controlUrl = controlUrl;
      bootstrapState.spaceId = targetSpaceId;
      bootstrapState.credActive = Boolean(credHandle?.active);
      bootstrapState.toolsActive = Boolean(toolsReady && toolsHandle?.active && agentToolsReady && agentToolsHandle?.active);
      bootstrapState.toolNames = liveToolNames;

      sendJson(res, 200, {
        ok: true,
        bootstrapped: true,
        credActive: bootstrapState.credActive,
        toolsActive: bootstrapState.toolsActive,
        toolCount: liveToolNames.length,
        toolNames: liveToolNames,
      });
    },
  });

  const unregisterPrepareStop = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/runtime/prepare-stop',
    auth: 'anonymous',
    async handler(req, res) {
      if (req.method !== 'POST') return sendJson(res, 405, { ok: false });
      if (!guardInternalRoute(req, res)) return;
      try {
        const ready = await prepareStop();
        sendJson(res, ready ? 200 : 409, ready ? { ok: true } : { ok: false, code: 'SESSION_BUSY' });
      } catch (err) {
        sendErrorResponse(res, err, 'Could not persist session inputs');
      }
    },
  });

  const unregisterMaterialize = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/sessions/materialize',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req, MAX_MATERIALIZE_BODY_BYTES);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await handleMaterializeSession({
          dshHome,
          workspaceRoot,
          configuredSpaceId,
          sessionQuery: ctx.get('sessionQuery'),
          body,
        });
        const published = await publishProjectSession(ctx.get('workspaceRegistry'), dshHome, result);
        sendJson(res, 200, published);
      } catch (err) {
        sendErrorResponse(res, err, 'Session materialization failed');
      }
    },
  });

  const unregisterExportActive = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/sessions/export-active',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await handleExportActiveSession({
          ctx, dshHome,
          workspaceRoot,
          sessionQuery: ctx.get('sessionQuery'),
          body,
        });
        sendJson(res, 200, result);
      } catch (err) {
        sendErrorResponse(res, err, 'Active session export failed');
      }
    },
  });

  const unregisterActivate = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/sessions/activate',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await handleActivateSession({
          dshHome,
          workspaceRoot,
          sessionQuery: ctx.get('sessionQuery'),
          body,
        });
        const published = await publishProjectSession(ctx.get('workspaceRegistry'), dshHome, result);
        sendJson(res, 200, published);
      } catch (err) {
        sendErrorResponse(res, err, 'Session activation failed');
      }
    },
  });

  const unregisterDiscard = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/sessions/discard',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await discardTransfer({ dshHome, body });
        sendJson(res, 200, result);
      } catch (err) {
        sendErrorResponse(res, err, 'Session staging discard failed');
      }
    },
  });

  const unregisterBotWakeRun = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/bots/wake-run',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await handleBotWakeRun({
          dshHome,
          configuredSpaceId,
          wakeRunner: ctx.get('wisleWakeRunner'),
          body,
        });
        sendJson(res, 200, result);
      } catch (err) {
        sendErrorResponse(res, err, 'Bot wake execution failed');
      }
    },
  });

  const unregisterBotStateStage = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/bots/state-stage',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req, MAX_MATERIALIZE_BODY_BYTES);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await stageBotTransfer({ dshHome, body });
        sendJson(res, 200, result);
      } catch (err) {
        sendErrorResponse(res, err, 'Bot state staging failed');
      }
    },
  });

  const unregisterBotStateActivate = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/bots/state-activate',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await handleBotStateActivate({ dshHome, body });
        sendJson(res, 200, result);
      } catch (err) {
        sendErrorResponse(res, err, 'Bot state activation failed');
      }
    },
  });

  const unregisterBotStateExport = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/bots/state-export',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }
      const auth = guardInternalRoute(req, res);
      if (!auth) return;

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendErrorResponse(res, err, 'Invalid JSON');
        return;
      }

      try {
        const result = await exportBotTransfer({ dshHome, body });
        sendJson(res, 200, result);
      } catch (err) {
        sendErrorResponse(res, err, 'Bot state export failed');
      }
    },
  });

  const unregisterGitRpc = ctx.connection.fetch.register({
    path: '/api/git/rpc',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request) {
      try {
        const body = await request.json();
        const value = await executeWorkspaceGitAction(workspaceRoot, body);
        return new Response(JSON.stringify({ ok: true, value }), {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      } catch (err) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: err instanceof Error ? err.message : 'Git RPC failed',
          }),
          {
            status: 400,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          },
        );
      }
    },
  });

  const unregisterWorkspaceList = ctx.connection.fetch.register({
    path: '/api/workspace/list',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request) {
      let body = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }
      const rpcId = typeof body?.rpcId === 'string' && body.rpcId ? body.rpcId : 'ws_list_1';
      const registry = ctx.get('workspaceRegistry');
      const rawList = registry && typeof registry.list === 'function' ? registry.list() : [];
      const items = Array.isArray(rawList)
        ? rawList.map((ws) => ({
            workspaceId: ws.id,
            path: ws.path,
            title: ws.title,
            sessionIds: Array.isArray(ws.sessionIds) ? [...ws.sessionIds] : [],
            createdAt: ws.createdAt,
            updatedAt: ws.updatedAt,
          }))
        : [];
      return new Response(
        JSON.stringify({
          type: 'server-response',
          rpcId,
          result: { ok: true, value: { items } },
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        },
      );
    },
  });

  ctx.effect(() => async () => {
    gatewayReady = false;
    cancelReady?.();
    credHandle?.dispose?.();
    toolsHandle?.dispose?.();
    agentToolsHandle?.dispose?.();
    credHandle = null;
    toolsHandle = null;
    agentToolsHandle = null;
    secretMod.storeInternalSecrets([]);
    await Promise.allSettled([
      Promise.resolve(unregisterWorkspaceList()),
      Promise.resolve(unregisterGitRpc()),
      Promise.resolve(unregisterBotStateExport()),
      Promise.resolve(unregisterBotStateActivate()),
      Promise.resolve(unregisterBotStateStage()),
      Promise.resolve(unregisterBotWakeRun()),
      Promise.resolve(unregisterDiscard()),
      Promise.resolve(unregisterActivate()),
      Promise.resolve(unregisterExportActive()),
      Promise.resolve(unregisterMaterialize()),
      Promise.resolve(unregisterPrepareStop()),
      Promise.resolve(unregisterBootstrap()),
      Promise.resolve(unregisterHealthz()),
      Promise.resolve(unregisterAuth()),
      Promise.resolve(ownerPeer.dispose()),
    ]);
  }, 'wisle-sandbox-plugin: lifecycle');
}
