/**
 * Zero-LLM monthly journal (`memory/journal/YYYY-MM.md`) writer and transactional
 * `bot_journal_outbox` drainer.
 *
 * Replaces the legacy 3x CAS retry window and 24-hour backfill with durable outbox
 * projection keyed by `(item_uid, terminal_version)`:
 * 1. `items-store.js` inserts into `bot_journal_outbox` in the same SQLite transaction
 *    that transitions an item to a terminal state (`done` / `canceled`).
 * 2. `drainPendingJournalEvents({ db, botHome, botId })` idempotently appends each
 *    unprojected event into `memory/journal/YYYY-MM.md` (atomic + fsync) and marks
 *    `projected_at` in `bot_journal_outbox`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { assertNotWhaleV1Path, writeAtomicFile } from './fs-home.js';
import {
  BotMemoryError,
  isoDate,
  isoYearMonth,
  normalizeFactKey,
  parseMemoryLine,
  splitLines,
} from './memory-helpers.js';

/** @param {any} item */
function formatItemStatusTag(item) {
  const status = String(item?.status ?? 'done').trim() || 'done';
  const links = Array.isArray(item?.links) ? item.links : [];
  const prLink = links.find((/** @type {any} */ l) => l?.kind === 'pr' && l?.ref);
  if (!prLink) return status;
  return `${status} (PR ${String(prLink.ref).replace(/[\r\n|]+/g, ' ').trim()})`;
}

/**
 * Format a closed Work Item into a single-line monthly journal entry.
 * @param {any} item
 * @param {string} dateStr
 * @param {{ itemUid?: string | null, terminalVersion?: number | null }} [outboxMeta]
 */
export function formatJournalItemLine(item, dateStr, outboxMeta = undefined) {
  const num = item?.number != null ? `item #${item.number}` : `item ${outboxMeta?.itemUid ?? item?.uid ?? 'unknown'}`;
  const statusTag = formatItemStatusTag(item);
  const title = String(item?.title ?? '').replace(/[\r\n|]+/g, ' ').replace(/\s+/gu, ' ').trim() || '(untitled)';
  const hasUidMeta = Boolean(outboxMeta?.itemUid) && Number.isFinite(Number(outboxMeta?.terminalVersion));
  const uidTag = hasUidMeta ? ` ${journalOutboxMarker(String(outboxMeta?.itemUid), Number(outboxMeta?.terminalVersion))}` : '';
  return `- ${dateStr} | ${num} | ${statusTag} | ${title}${uidTag}`;
}

/**
 * Build an idempotent dedupe marker for an outbox event `(item_uid, terminal_version)`.
 * @param {string} itemUid
 * @param {number} terminalVersion
 */
export function journalOutboxMarker(itemUid, terminalVersion) {
  return `[uid:${String(itemUid)}@v${Number(terminalVersion)}]`;
}

/**
 * @param {string[]} existingLines
 * @param {string} key
 */
function hasJournalDuplicate(existingLines, key) {
  if (key.startsWith('[uid:') || key.startsWith('| item #')) {
    return existingLines.some((l) => l.includes(key));
  }
  return existingLines.some(
    (l) => normalizeFactKey(l) === key || normalizeFactKey(parseMemoryLine(l).body) === key,
  );
}

/** @param {{ item?: any, line?: string | null, dedupeKey?: string | null, date?: string | null, at: number }} spec */
function resolveJournalEntrySpec({ item, line, dedupeKey, date, at }) {
  const dateStr = date || (item?.closedAt ? isoDate(item.closedAt) : isoDate(at));
  const yearMonth = /^\d{4}-\d{2}/.test(dateStr) ? dateStr.slice(0, 7) : isoYearMonth(at);
  const entryLine = String(line ?? (item ? formatJournalItemLine(item, dateStr) : '')).trim();
  if (!entryLine) throw new BotMemoryError('invalid_argument', 'Either item or line is required for journal entry');
  const defaultKey = item?.number != null ? `| item #${item.number} |` : normalizeFactKey(entryLine);
  return { yearMonth, entryLine, key: dedupeKey ?? defaultKey };
}

/**
 * Append a line to `memory/journal/YYYY-MM.md` atomically with `fsync` and idempotent dedupe.
 * Zero LLM cost.
 * @param {{ homeDir: string, item?: any, line?: string | null, dedupeKey?: string | null, date?: string | null, at?: number }} params
 */
export function appendJournalEntry({ homeDir, item = null, line = null, dedupeKey = null, date = null, at = Date.now() }) {
  if (!homeDir) throw new BotMemoryError('invalid_argument', 'homeDir is required');
  assertNotWhaleV1Path(homeDir);
  const { yearMonth, entryLine, key } = resolveJournalEntrySpec({ item, line, dedupeKey, date, at });
  const journalDir = path.join(homeDir, 'memory', 'journal');
  const filePath = path.join(journalDir, `${yearMonth}.md`);
  fs.mkdirSync(journalDir, { recursive: true });

  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : `# Journal ${yearMonth}\n`;
  if (hasJournalDuplicate(splitLines(existing), key)) {
    return { appended: false, duplicate: true, filePath, yearMonth, line: entryLine };
  }
  const sep = existing.endsWith('\n') ? '' : '\n';
  writeAtomicFile(filePath, `${existing}${sep}${entryLine}\n`, { fsync: true });
  return { appended: true, duplicate: false, filePath, yearMonth, line: entryLine };
}

/** @param {any} db */
function hasJournalOutboxTable(db) {
  if (!db || typeof db.prepare !== 'function') return false;
  try {
    const row = db.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'bot_journal_outbox'",
    ).get();
    return Boolean(row?.name);
  } catch {
    return false;
  }
}

/** @param {string | null | undefined} raw */
function parseOutboxPayload(raw) {
  if (!raw || typeof raw !== 'string') return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

/** @param {any} row @param {string} targetHome @param {number} at */
function projectOutboxRow(row, targetHome, at) {
  const payload = parseOutboxPayload(row.payload_json);
  const rawTs = Number(payload.closedAt ?? payload.updatedAt ?? row.created_at ?? at);
  const safeTs = Number.isFinite(rawTs) && rawTs > 0 ? rawTs : at;
  const dateStr = isoDate(safeTs);
  const itemView = {
    uid: row.item_uid,
    number: payload.number ?? null,
    status: payload.status ?? (row.event_type === 'item_canceled' ? 'canceled' : 'done'),
    title: payload.title ?? payload.summary ?? '',
    links: Array.isArray(payload.links) ? payload.links : [],
    closedAt: safeTs,
  };
  const marker = journalOutboxMarker(row.item_uid, Number(row.terminal_version));
  const entryLine = formatJournalItemLine(itemView, dateStr, {
    itemUid: String(row.item_uid),
    terminalVersion: Number(row.terminal_version),
  });
  return appendJournalEntry({ homeDir: targetHome, line: entryLine, dedupeKey: marker, date: dateStr, at: safeTs });
}

/**
 * Drain unprojected rows from `bot_journal_outbox` for a bot (or all bots via `resolveBotHome`),
 * idempotently projecting each `(item_uid, terminal_version)` into `memory/journal/YYYY-MM.md`
 * and marking `projected_at` in SQLite.
 *
 * @param {{ db: any, botHome?: string | null, botId?: string | null, resolveBotHome?: ((botId: string) => string | null) | null, at?: number }} params
 */
export function drainPendingJournalEvents({ db, botHome = null, botId = null, resolveBotHome = null, at = Date.now() }) {
  if (!hasJournalOutboxTable(db)) {
    return { ok: true, scanned: 0, appended: 0, duplicates: 0, skipped: 0, files: [] };
  }

  const rows = botId
    ? db.prepare(
      'SELECT id, bot_id, item_uid, terminal_version, event_type, payload_json, created_at FROM bot_journal_outbox WHERE bot_id = ? AND projected_at IS NULL ORDER BY id ASC',
    ).all(String(botId))
    : db.prepare(
      'SELECT id, bot_id, item_uid, terminal_version, event_type, payload_json, created_at FROM bot_journal_outbox WHERE projected_at IS NULL ORDER BY id ASC',
    ).all();

  const markProjected = db.prepare('UPDATE bot_journal_outbox SET projected_at = ? WHERE id = ? AND projected_at IS NULL');
  let scanned = 0;
  let appended = 0;
  let duplicates = 0;
  let skipped = 0;
  /** @type {Set<string>} */
  const files = new Set();

  for (const row of rows) {
    scanned += 1;
    const targetHome = botHome || (typeof resolveBotHome === 'function' ? resolveBotHome(String(row.bot_id)) : null);
    if (!targetHome || !fs.existsSync(targetHome)) {
      skipped += 1;
      continue;
    }
    const res = projectOutboxRow(row, targetHome, at);
    markProjected.run(at, row.id);
    files.add(res.filePath);
    if (res.appended) appended += 1;
    else duplicates += 1;
  }

  return { ok: true, scanned, appended, duplicates, skipped, files: [...files] };
}
