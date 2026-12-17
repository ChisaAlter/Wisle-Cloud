/**
 * Low-level primitives for Capy five-way Bot Memory:
 * `BotMemoryError`, line parsing/formatting, secret redaction, `NOTES.md` I/O,
 * and two-phase atomic `MEMORY.md -> NOTES.md` migration with crash recovery
 * and third-version concurrency conflict detection.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createSecretRedactor, defaultSecretRedactor } from 'dsh-shared/secret-redactor';
import { assertNotWhaleV1Path, sha256Hex, writeAtomicFile, writeExclusiveFile } from './fs-home.js';

export const MEMORY_SOURCE_SEPARATOR = ' · from: ';
export const MEMORY_MIGRATION_REL_PATH = '.whale/memory-migration.json';
export const NOTES_LOCK_REL_PATH = '.whale/notes.lock';
export const LEGACY_MEMORY_ARCHIVE_REL_PATH = 'memory/legacy-memory.md';

const NOTES_LOCK_STALE_MS = 30_000;
const NOTES_LOCK_TIMEOUT_MS = 3_000;
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

const SPOOFED_SOURCE_RE = /\s*·\s*from\s*:/giu;
const BULLET_LINE_RE = /^(\s*[-*+]\s+)(.*)$/u;
const NUMBERED_LINE_RE = /^(\s*\d+[.)]\s+)(.*)$/u;
const DATED_BODY_RE = /^(\d{4}-\d{2}-\d{2})(?:\s*[:–—-]\s*|\s+)(.*)$/u;
const SOURCE_SUFFIX_RE = /^(.*?)\s*·\s*from:\s*(.+)$/u;
const FENCE_OPEN_RE = /^[ ]{0,3}(`{3,}|~{3,})(.*)$/u;
const FENCE_CLOSE_RE = /^[ ]{0,3}(`{3,}|~{3,})[ \t]*$/u;
const HEADING_RE = /^\s*#{1,6}(?:\s|$)/u;
const HR_RE = /^\s*(?:(?:-\s*){3,}|(?:\*\s*){3,}|(?:_\s*){3,})$/u;

const memoryRedactor = createSecretRedactor({ pool: defaultSecretRedactor.pool, profile: 'memory' });

export class BotMemoryError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, any>} [data]
   */
  constructor(code, message, data = undefined) {
    super(message);
    this.name = 'BotMemoryError';
    this.code = code;
    if (data !== undefined) this.data = data;
  }
}

/** @param {number} ts */
export function isoDate(ts) {
  return new Date(ts).toISOString().slice(0, 10);
}

/** @param {number} ts */
export function isoYearMonth(ts) {
  return isoDate(ts).slice(0, 7);
}

/** @param {string} dateStr */
export function parseDateMs(dateStr) {
  const ms = Date.parse(`${dateStr}T00:00:00Z`);
  return Number.isFinite(ms) ? ms : null;
}

/** @param {string} text */
export function normalizeFactKey(text) {
  return String(text ?? '').replace(/\s+/gu, ' ').trim().toLowerCase();
}

/** @param {string} text */
export function sanitizeFactBody(text) {
  return String(text ?? '')
    .replace(/\r?\n/gu, ' ')
    .replace(SPOOFED_SOURCE_RE, ' - from:')
    .replace(/\s+/gu, ' ')
    .trim();
}

/** @param {string} sourceLabel */
export function sanitizeSourceLabel(sourceLabel) {
  return String(sourceLabel ?? '')
    .replace(/\r?\n/gu, ' ')
    .replace(SPOOFED_SOURCE_RE, ' - from:')
    .replace(/\s+/gu, ' ')
    .trim()
    .slice(0, 240);
}

/**
 * Parse a single standalone line of `NOTES.md` or journal markdown.
 * @param {string} line
 */
export function parseMemoryLine(line) {
  const raw = String(line ?? '');
  const trimmed = raw.trim();
  if (!trimmed || HEADING_RE.test(trimmed) || HR_RE.test(trimmed)) {
    return { isFact: false, raw, bullet: '', date: null, body: raw, source: null, key: '' };
  }
  const bulletMatch = BULLET_LINE_RE.exec(raw);
  const numMatch = !bulletMatch ? NUMBERED_LINE_RE.exec(raw) : null;
  const bullet = bulletMatch ? bulletMatch[1] : (numMatch ? numMatch[1] : '');
  let body = (bulletMatch ? bulletMatch[2] : (numMatch ? numMatch[2] : trimmed)).trim();
  if (!body) {
    return { isFact: false, raw, bullet: '', date: null, body: raw, source: null, key: '' };
  }
  let source = null;
  const sourceMatch = SOURCE_SUFFIX_RE.exec(body);
  if (sourceMatch) {
    body = sourceMatch[1].trim();
    source = sourceMatch[2].trim() || null;
  }
  let date = null;
  const dateMatch = DATED_BODY_RE.exec(body);
  if (dateMatch) {
    date = dateMatch[1];
    body = dateMatch[2].trim();
  }
  if (!body) {
    return { isFact: false, raw, bullet: '', date: null, body: raw, source: null, key: '' };
  }
  return {
    isFact: true,
    raw,
    bullet,
    date,
    body,
    source,
    key: normalizeFactKey(body),
  };
}

/** @param {{ bullet?: string, date?: string | null, body: string, source?: string | null }} parts */
export function formatFactLine({ bullet = '- ', date = null, body, source = null }) {
  const safeBody = sanitizeFactBody(body);
  const datePart = date ? `${date} ` : '';
  const sourcePart = source ? `${MEMORY_SOURCE_SEPARATOR}${sanitizeSourceLabel(source)}` : '';
  return `${bullet}${datePart}${safeBody}${sourcePart}`;
}

/**
 * Scan and redact credential-like strings from text via canonical `secret-redactor` (`profile: 'memory'`).
 * @param {string} text
 */
export function redactSecrets(text) {
  const res = memoryRedactor.redactText(String(text ?? ''), { profile: 'memory' });
  return { text: res.text, redacted: res.redacted };
}

/** @param {string} text */
export function splitLines(text) {
  const normalized = String(text ?? '').replace(/\r\n/gu, '\n');
  if (!normalized) return [];
  const trimmedTrailing = normalized.endsWith('\n') ? normalized.slice(0, -1) : normalized;
  return trimmedTrailing === '' ? [] : trimmedTrailing.split('\n');
}

/** @param {string[]} lines */
export function joinLines(lines) {
  return lines.length === 0 ? '' : `${lines.join('\n')}\n`;
}

/** @param {number} ms */
function sleepSyncMs(ms) {
  Atomics.wait(SLEEP_BUFFER, 0, 0, Math.max(1, ms));
}

/** @param {number} pid */
function isPidDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  if (pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return /** @type {any} */ (err)?.code === 'ESRCH';
  }
}

/** @param {string} lockPath @param {number} staleMs */
function tryReclaimStaleNotesLock(lockPath, staleMs) {
  try {
    const stat = fs.statSync(lockPath);
    const raw = fs.readFileSync(lockPath, 'utf8');
    const parsed = JSON.parse(raw);
    const acquiredAt = Number(parsed?.acquiredAt ?? stat.mtimeMs);
    const expired = Number.isFinite(acquiredAt) && (Date.now() - acquiredAt) > staleMs;
    const deadOwner = parsed?.pid !== undefined && isPidDead(Number(parsed.pid));
    if (expired || deadOwner) {
      fs.unlinkSync(lockPath);
      return true;
    }
  } catch (err) {
    if (/** @type {any} */ (err)?.code === 'ENOENT') return true;
    try {
      const stat = fs.statSync(lockPath);
      if ((Date.now() - stat.mtimeMs) > staleMs) {
        fs.unlinkSync(lockPath);
        return true;
      }
    } catch { /* Ignore. */ }
  }
  return false;
}

/**
 * Cross-process exclusive lock (`.whale/notes.lock`, `O_CREAT|O_EXCL`) with stale-lock recovery
 * to serialize `NOTES.md` writes and legacy `MEMORY.md -> NOTES.md` migration.
 * @template T
 * @param {string} homeDir
 * @param {() => T} fn
 * @param {{ staleMs?: number, timeoutMs?: number }} [options]
 * @returns {T}
 */
export function withNotesLock(homeDir, fn, options = {}) {
  assertNotWhaleV1Path(homeDir);
  const lockPath = path.join(homeDir, NOTES_LOCK_REL_PATH);
  const staleMs = Number.isFinite(options.staleMs) ? Number(options.staleMs) : NOTES_LOCK_STALE_MS;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Number(options.timeoutMs) : NOTES_LOCK_TIMEOUT_MS;
  const nonce = crypto.randomUUID();
  const payload = JSON.stringify({ pid: process.pid, acquiredAt: Date.now(), nonce });
  const deadline = Date.now() + timeoutMs;

  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  let acquired = false;
  while (!acquired) {
    try {
      writeExclusiveFile(lockPath, payload);
      acquired = true;
    } catch (err) {
      if (/** @type {any} */ (err)?.code !== 'EEXIST') throw err;
      if (tryReclaimStaleNotesLock(lockPath, staleMs)) continue;
      if (Date.now() >= deadline) {
        throw new BotMemoryError('notes_lock_timeout', `Timed out acquiring ${NOTES_LOCK_REL_PATH}`);
      }
      sleepSyncMs(10);
    }
  }

  try {
    return fn();
  } finally {
    try {
      if (fs.existsSync(lockPath) && fs.readFileSync(lockPath, 'utf8') === payload) {
        fs.unlinkSync(lockPath);
      }
    } catch { /* Best-effort lock release. */ }
  }
}

/** @param {string} homeDir */
export function readNotesRaw(homeDir) {
  assertNotWhaleV1Path(homeDir);
  const file = path.join(homeDir, 'NOTES.md');
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
}

/** @param {string} homeDir @param {string} content */
export function writeNotesRaw(homeDir, content) {
  return withNotesLock(homeDir, () => {
    writeAtomicFile(path.join(homeDir, 'NOTES.md'), content, { fsync: true });
  });
}

/**
 * Collect fact entries from lines while skipping fenced code blocks (`` ``` `` / `~~~`).
 * @param {string[] | string} linesOrText
 */
export function collectFactEntries(linesOrText) {
  const lines = Array.isArray(linesOrText) ? linesOrText : splitLines(String(linesOrText ?? ''));
  /** @type {Array<{ isFact: true, raw: string, bullet: string, date: string | null, body: string, source: string | null, key: string, index: number }>} */
  const out = [];
  /** @type {{ char: string, len: number } | null} */
  let fence = null;
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    if (fence) {
      const closeMatch = FENCE_CLOSE_RE.exec(raw);
      if (closeMatch && closeMatch[1][0] === fence.char && closeMatch[1].length >= fence.len) {
        fence = null;
      }
      continue;
    }
    const openMatch = FENCE_OPEN_RE.exec(raw);
    if (openMatch && (openMatch[1][0] !== '`' || !openMatch[2].includes('`'))) {
      fence = { char: openMatch[1][0], len: openMatch[1].length };
      continue;
    }
    const parsed = parseMemoryLine(raw);
    if (!parsed.isFact || !parsed.key) continue;
    out.push({ ...parsed, isFact: true, index: i });
  }
  return out;
}

/** @param {Buffer | string} input */
function digestContent(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
  return { buf, sha256: sha256Hex(buf), bytes: buf.length };
}

/** @param {string} receiptPath */
export function readMemoryMigrationReceipt(receiptPath) {
  if (!fs.existsSync(receiptPath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

/** @param {string} receiptPath @param {Record<string, any>} record */
function writeMigrationReceipt(receiptPath, record) {
  writeAtomicFile(receiptPath, `${JSON.stringify(record, null, 2)}\n`, { fsync: true });
}

/**
 * Deterministically merge legacy `MEMORY.md` content into existing `NOTES.md` without losing data.
 * @param {string} existingNotesText
 * @param {string} sourceMemoryText
 */
export function mergeLegacyMemoryIntoNotes(existingNotesText, sourceMemoryText) {
  const existing = String(existingNotesText ?? '');
  const source = String(sourceMemoryText ?? '');
  if (!source.trim()) return existing || '# Notes\n\n';
  const existingTrimmed = existing.trim();
  if (!existingTrimmed || existingTrimmed === '# Notes') {
    return source.endsWith('\n') ? source : `${source}\n`;
  }
  if (existing.includes(source.trim())) {
    return existing;
  }
  const sep = existing.endsWith('\n\n') ? '' : (existing.endsWith('\n') ? '\n' : '\n\n');
  const tail = source.endsWith('\n') ? source : `${source}\n`;
  return `${existing}${sep}## Migrated from MEMORY.md\n\n${tail}`;
}

/**
 * Safely archive legacy `MEMORY.md` bytes into `memory/legacy-memory.md` with fsync
 * and read-back verification before removing `MEMORY.md`.
 * @param {string} archivePath
 * @param {Buffer} sourceBuf
 * @param {string} sourceSha256
 */
function archiveLegacyMemorySafely(archivePath, sourceBuf, sourceSha256) {
  const sourceText = sourceBuf.toString('utf8');
  if (fs.existsSync(archivePath)) {
    const existingBuf = fs.readFileSync(archivePath);
    if (sha256Hex(existingBuf) === sourceSha256) return;
    const existingText = existingBuf.toString('utf8');
    if (existingText.includes(sourceText)) return;
    const sep = existingText.endsWith('\n\n') ? '' : (existingText.endsWith('\n') ? '\n' : '\n\n');
    const combined = `${existingText}${sep}<!-- archived-legacy-memory sha256:${sourceSha256} -->\n${sourceText}`;
    writeAtomicFile(archivePath, combined, { fsync: true });
    const verifyCombined = fs.readFileSync(archivePath, 'utf8');
    if (!verifyCombined.includes(sourceText)) {
      throw new BotMemoryError('migration_archive_verify_failed', 'Failed to verify archived legacy memory');
    }
    return;
  }
  writeAtomicFile(archivePath, sourceBuf, { fsync: true });
  const verifyBuf = fs.readFileSync(archivePath);
  if (sha256Hex(verifyBuf) !== sourceSha256 || verifyBuf.length !== sourceBuf.length) {
    throw new BotMemoryError('migration_archive_verify_failed', 'Archived legacy-memory.md digest mismatch');
  }
}

/** @param {string} receiptPath @param {Record<string, any>} base @param {string} reason @param {number} at */
function recordMigrationConflict(receiptPath, base, reason, at) {
  const conflictRecord = { ...base, phase: 'conflict', conflictReason: reason, updatedAt: at };
  writeMigrationReceipt(receiptPath, conflictRecord);
  return { status: 'conflict', migrated: false, conflict: true, reason, receipt: conflictRecord };
}

/** @param {string} filePath */
function readFileDigestIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const stat = fs.statSync(filePath);
  const digest = digestContent(fs.readFileSync(filePath));
  return { ...digest, ino: String(stat.ino), size: stat.size };
}

/** @param {Record<string, any>} receipt @param {{ sha256: string, bytes: number } | null} digest */
function matchesSourceDigest(receipt, digest) {
  return Boolean(digest && digest.sha256 === receipt.sourceSha256 && digest.bytes === receipt.sourceBytes);
}

/** @param {Record<string, any>} receipt @param {{ sha256: string, bytes: number, ino?: string, size?: number } | null} digest */
function classifyTargetDigest(receipt, digest) {
  const matchesBaseIno = !receipt.baseTargetIno || (digest?.ino !== undefined && String(digest.ino) === String(receipt.baseTargetIno));
  const matchesBase = receipt.baseTargetExists
    ? Boolean(digest && matchesBaseIno && digest.sha256 === receipt.baseTargetSha256 && digest.bytes === receipt.baseTargetBytes)
    : !digest;
  const matchesExpected = Boolean(
    digest && digest.sha256 === receipt.expectedTargetSha256 && digest.bytes === receipt.expectedTargetBytes,
  );
  return { matchesBase, matchesExpected };
}

/** @param {{ receiptPath: string, targetPath: string, archivePath: string, existingReceipt: any, at: number }} ctx */
function handleMissingSourceMigration({ receiptPath, targetPath, archivePath, existingReceipt, at }) {
  if (existingReceipt?.phase === 'completed') {
    return { status: 'already_completed', migrated: false, conflict: false, receipt: existingReceipt };
  }
  if (existingReceipt?.phase === 'committed' && fs.existsSync(targetPath) && fs.existsSync(archivePath)) {
    const completed = { ...existingReceipt, phase: 'completed', archivedAt: existingReceipt.archivedAt ?? at, updatedAt: at };
    writeMigrationReceipt(receiptPath, completed);
    return { status: 'completed', migrated: true, recovered: true, conflict: false, receipt: completed };
  }
  return { status: 'noop', migrated: false, conflict: false, receipt: existingReceipt };
}

/** @param {{ existingReceipt: any, curSource: any, curTarget: any, receiptPath: string, sourcePath: string, archivePath: string, at: number }} ctx */
function resumeFromExistingReceipt({ existingReceipt, curSource, curTarget, receiptPath, sourcePath, archivePath, at }) {
  if (existingReceipt.phase === 'conflict') {
    return { done: { status: 'conflict', migrated: false, conflict: true, reason: existingReceipt.conflictReason || 'previous_conflict', receipt: existingReceipt } };
  }
  if (existingReceipt.phase === 'completed') {
    if (!matchesSourceDigest(existingReceipt, curSource)) {
      return { done: recordMigrationConflict(receiptPath, existingReceipt, 'source_reappeared_with_third_version', at) };
    }
    archiveLegacyMemorySafely(archivePath, curSource.buf, curSource.sha256);
    fs.unlinkSync(sourcePath);
    return { done: { status: 'already_completed', migrated: false, recovered: true, conflict: false, receipt: existingReceipt } };
  }
  if (!matchesSourceDigest(existingReceipt, curSource)) {
    return { done: recordMigrationConflict(receiptPath, existingReceipt, 'source_modified_concurrently', at) };
  }
  const { matchesBase, matchesExpected } = classifyTargetDigest(existingReceipt, curTarget);
  if (!matchesBase && !matchesExpected) {
    return { done: recordMigrationConflict(receiptPath, existingReceipt, 'target_third_version_conflict', at) };
  }
  const mergedText = matchesExpected
    ? null
    : mergeLegacyMemoryIntoNotes(curTarget ? curTarget.buf.toString('utf8') : '', curSource.buf.toString('utf8'));
  return { intent: existingReceipt, mergedText, recovered: true };
}

/** @param {string} homeDir @param {string} backupPath @param {number} at */
function preserveConflictBackup(homeDir, backupPath, at) {
  const baseRel = `memory/notes-migration-conflict-${Math.trunc(at)}.md`;
  let finalRel = baseRel;
  let dest = path.join(homeDir, finalRel);
  if (fs.existsSync(dest)) {
    finalRel = `memory/notes-migration-conflict-${Math.trunc(at)}-${crypto.randomBytes(3).toString('hex')}.md`;
    dest = path.join(homeDir, finalRel);
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.renameSync(backupPath, dest);
  return finalRel;
}

/** @param {{ homeDir: string, intent: any, targetPath: string, backupPath: string, receiptPath: string, at: number }} ctx */
function reconcileMovedBackup({ homeDir, intent, targetPath, backupPath, receiptPath, at }) {
  const backupDigest = readFileDigestIfExists(backupPath);
  if (classifyTargetDigest(intent, backupDigest).matchesBase) return null;
  const currentTarget = readFileDigestIfExists(targetPath);
  if (classifyTargetDigest(intent, currentTarget).matchesExpected) {
    fs.renameSync(backupPath, targetPath);
    return recordMigrationConflict(receiptPath, { ...intent, backupFile: null }, 'target_third_version_conflict', at);
  }
  const conflictBackupFile = backupDigest ? preserveConflictBackup(homeDir, backupPath, at) : intent.backupFile;
  return recordMigrationConflict(receiptPath, { ...intent, backupFile: null, conflictBackupFile }, 'target_third_version_conflict', at);
}

/** @param {{ homeDir: string, targetPath: string, receiptPath: string, existingReceipt: any, at: number }} ctx */
function recoverPendingBackup({ homeDir, targetPath, receiptPath, existingReceipt, at }) {
  const rel = typeof existingReceipt?.backupFile === 'string' ? existingReceipt.backupFile.trim() : '';
  if (!rel || existingReceipt?.phase === 'conflict' || existingReceipt?.phase === 'completed') return null;
  const backupPath = path.join(homeDir, rel);
  if (!fs.existsSync(backupPath)) return null;
  if (!fs.existsSync(targetPath)) {
    fs.renameSync(backupPath, targetPath);
    return null;
  }
  return reconcileMovedBackup({ homeDir, intent: existingReceipt, targetPath, backupPath, receiptPath, at });
}

/** @param {{ curSource: any, curTarget: any, receiptPath: string, at: number, _testHooks: any }} ctx */
function createFreshMigrationIntent({ curSource, curTarget, receiptPath, at, _testHooks }) {
  const mergedText = mergeLegacyMemoryIntoNotes(curTarget ? curTarget.buf.toString('utf8') : '', curSource.buf.toString('utf8'));
  const expected = digestContent(mergedText);
  const intent = {
    schemaVersion: 1,
    phase: 'intent',
    startedAt: at,
    updatedAt: at,
    sourceFile: 'MEMORY.md',
    targetFile: 'NOTES.md',
    archiveFile: LEGACY_MEMORY_ARCHIVE_REL_PATH,
    backupFile: curTarget ? `.whale/notes-migration-backup-${crypto.randomBytes(6).toString('hex')}.md` : null,
    sourceSha256: curSource.sha256,
    sourceBytes: curSource.bytes,
    baseTargetExists: Boolean(curTarget),
    baseTargetIno: curTarget?.ino ?? null,
    baseTargetSha256: curTarget?.sha256 ?? null,
    baseTargetBytes: curTarget?.bytes ?? 0,
    expectedTargetSha256: expected.sha256,
    expectedTargetBytes: expected.bytes,
  };
  writeMigrationReceipt(receiptPath, intent);
  _testHooks?.afterIntent?.(intent);
  return { intent, mergedText, recovered: false };
}

/** @param {{ homeDir: string, intent: any, nextDigest: { buf: Buffer, sha256: string, bytes: number }, targetPath: string, receiptPath: string, at: number, _testHooks: any }} ctx */
function replaceExistingNotesWithoutOverwrite({ homeDir, intent, nextDigest, targetPath, receiptPath, at, _testHooks }) {
  let workingIntent = intent;
  if (!workingIntent.backupFile) {
    workingIntent = { ...intent, backupFile: `.whale/notes-migration-backup-${crypto.randomBytes(6).toString('hex')}.md`, updatedAt: at };
    writeMigrationReceipt(receiptPath, workingIntent);
  }
  const backupPath = path.join(homeDir, workingIntent.backupFile);
  fs.mkdirSync(path.dirname(backupPath), { recursive: true });
  try {
    fs.renameSync(targetPath, backupPath);
  } catch (err) {
    if (/** @type {any} */ (err)?.code === 'ENOENT') {
      return { conflict: recordMigrationConflict(receiptPath, workingIntent, 'target_third_version_conflict', at), intent: workingIntent };
    }
    throw err;
  }
  _testHooks?.afterMoveAside?.(workingIntent, backupPath);
  try {
    writeExclusiveFile(targetPath, nextDigest.buf);
  } catch (err) {
    if (/** @type {any} */ (err)?.code === 'EEXIST') {
      const backupDigest = readFileDigestIfExists(backupPath);
      const conflictBackupFile = backupDigest && !classifyTargetDigest(workingIntent, backupDigest).matchesBase
        ? preserveConflictBackup(homeDir, backupPath, at)
        : workingIntent.backupFile;
      return {
        conflict: recordMigrationConflict(receiptPath, { ...workingIntent, conflictBackupFile }, 'target_third_version_conflict', at),
        intent: workingIntent,
      };
    }
    if (!fs.existsSync(targetPath) && fs.existsSync(backupPath)) {
      try { fs.renameSync(backupPath, targetPath); } catch { /* Best-effort restore. */ }
    }
    throw err;
  }
  _testHooks?.beforeBackupVerify?.(workingIntent, backupPath);
  const conflict = reconcileMovedBackup({ homeDir, intent: workingIntent, targetPath, backupPath, receiptPath, at });
  return { conflict, intent: workingIntent };
}

/** @param {{ homeDir: string, intent: any, mergedText: string | null, sourcePath: string, targetPath: string, receiptPath: string, at: number, _testHooks: any }} ctx */
function writeNotesTargetPhase({ homeDir, intent, mergedText, sourcePath, targetPath, receiptPath, at, _testHooks }) {
  const preSource = readFileDigestIfExists(sourcePath);
  if (!preSource || !matchesSourceDigest(intent, preSource)) {
    return { conflict: recordMigrationConflict(receiptPath, intent, 'source_modified_concurrently', at), intent };
  }
  const preTarget = readFileDigestIfExists(targetPath);
  const { matchesBase, matchesExpected } = classifyTargetDigest(intent, preTarget);
  if (!matchesBase && !matchesExpected) {
    return { conflict: recordMigrationConflict(receiptPath, intent, 'target_third_version_conflict', at), intent };
  }
  let workingIntent = intent;
  if (!matchesExpected) {
    const nextText = mergedText ?? mergeLegacyMemoryIntoNotes(preTarget ? preTarget.buf.toString('utf8') : '', preSource.buf.toString('utf8'));
    const nextDigest = digestContent(nextText);
    if (nextDigest.sha256 !== intent.expectedTargetSha256 || nextDigest.bytes !== intent.expectedTargetBytes) {
      return { conflict: recordMigrationConflict(receiptPath, intent, 'target_digest_mismatch_before_write', at), intent };
    }
    _testHooks?.beforeTargetWrite?.(intent);
    if (!intent.baseTargetExists) {
      try {
        writeExclusiveFile(targetPath, nextDigest.buf);
      } catch (err) {
        if (/** @type {any} */ (err)?.code === 'EEXIST') {
          return { conflict: recordMigrationConflict(receiptPath, intent, 'target_third_version_conflict', at), intent };
        }
        throw err;
      }
    } else {
      const replaced = replaceExistingNotesWithoutOverwrite({ homeDir, intent, nextDigest, targetPath, receiptPath, at, _testHooks });
      workingIntent = replaced.intent;
      if (replaced.conflict) return replaced;
    }
    _testHooks?.afterTargetWrite?.(workingIntent);
  }
  return { conflict: null, intent: workingIntent };
}

/** @param {string} homeDir @param {any} intent */
function cleanupMigrationBackup(homeDir, intent) {
  const rel = typeof intent?.backupFile === 'string' ? intent.backupFile.trim() : '';
  if (!rel) return;
  const backupPath = path.join(homeDir, rel);
  if (fs.existsSync(backupPath)) {
    try { fs.unlinkSync(backupPath); } catch { /* Best-effort cleanup. */ }
  }
}

/**
 * Two-phase atomic migration from legacy `MEMORY.md` -> `NOTES.md` serialized by `.whale/notes.lock`.
 *
 * @param {{ homeDir: string, at?: number, lockTimeoutMs?: number, _testHooks?: { afterIntent?: (r: any) => void, beforeTargetWrite?: (r: any) => void, afterMoveAside?: (r: any, backupPath: string) => void, beforeBackupVerify?: (r: any, backupPath: string) => void, afterTargetWrite?: (r: any) => void, afterCommitReceipt?: (r: any) => void, afterArchive?: (r: any) => void } }} params
 */
export function migrateLegacyMemoryToNotes({ homeDir, at = Date.now(), lockTimeoutMs = undefined, _testHooks = undefined }) {
  if (!homeDir) throw new BotMemoryError('invalid_argument', 'homeDir is required');
  return withNotesLock(homeDir, () => {
    const sourcePath = path.join(homeDir, 'MEMORY.md');
    const targetPath = path.join(homeDir, 'NOTES.md');
    const archivePath = path.join(homeDir, LEGACY_MEMORY_ARCHIVE_REL_PATH);
    const receiptPath = path.join(homeDir, MEMORY_MIGRATION_REL_PATH);
    const existingReceipt = readMemoryMigrationReceipt(receiptPath);

    const backupConflict = recoverPendingBackup({ homeDir, targetPath, receiptPath, existingReceipt, at });
    if (backupConflict) return backupConflict;

    if (!fs.existsSync(sourcePath)) {
      return handleMissingSourceMigration({ receiptPath, targetPath, archivePath, existingReceipt, at });
    }

    const curSource = readFileDigestIfExists(sourcePath);
    if (!curSource) {
      return handleMissingSourceMigration({ receiptPath, targetPath, archivePath, existingReceipt, at });
    }
    const curTarget = readFileDigestIfExists(targetPath);
    const phase1 = existingReceipt
      ? resumeFromExistingReceipt({ existingReceipt, curSource, curTarget, receiptPath, sourcePath, archivePath, at })
      : createFreshMigrationIntent({ curSource, curTarget, receiptPath, at, _testHooks });
    if ('done' in phase1 && phase1.done) return phase1.done;

    const { mergedText, recovered } = phase1;
    const writePhase = writeNotesTargetPhase({ homeDir, intent: phase1.intent, mergedText, sourcePath, targetPath, receiptPath, at, _testHooks });
    if (writePhase.conflict) return writePhase.conflict;
    const { intent } = writePhase;

    const verifiedTarget = readFileDigestIfExists(targetPath);
    if (!classifyTargetDigest(intent, verifiedTarget).matchesExpected) {
      return recordMigrationConflict(receiptPath, intent, 'target_verification_failed', at);
    }
    const verifySource = readFileDigestIfExists(sourcePath);
    if (!verifySource || !matchesSourceDigest(intent, verifySource)) {
      return recordMigrationConflict(receiptPath, intent, 'source_modified_concurrently', at);
    }

    const committed = { ...intent, phase: 'committed', verifiedAt: intent.verifiedAt ?? at, updatedAt: at };
    writeMigrationReceipt(receiptPath, committed);
    cleanupMigrationBackup(homeDir, committed);
    _testHooks?.afterCommitReceipt?.(committed);

    archiveLegacyMemorySafely(archivePath, verifySource.buf, verifySource.sha256);
    if (fs.existsSync(sourcePath)) fs.unlinkSync(sourcePath);
    _testHooks?.afterArchive?.(committed);

    const completed = { ...committed, phase: 'completed', archivedAt: at, updatedAt: at };
    writeMigrationReceipt(receiptPath, completed);
    return { status: 'completed', migrated: true, recovered, conflict: false, receipt: completed };
  }, lockTimeoutMs ? { timeoutMs: lockTimeoutMs } : undefined);
}
