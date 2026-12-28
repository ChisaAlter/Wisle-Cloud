/**
 * Capy Five-Way Bot Memory Service:
 * 1. `SOUL.md` — static persona + fence-aware `## Never` / `## 禁止事项` (in `fs-home.js`).
 * 2. `NOTES.md` — on-demand durable notes + post-compaction `(botId, sessionId, compactionGeneration)`
 *    first-read obligation + two-phase atomic migration from legacy `MEMORY.md`.
 * 3. `memory/journal/YYYY-MM.md` — zero-LLM outbox-driven monthly work journal (`bot_journal_outbox`).
 * 4. `reports/` & `decisions/` + `memory/legacy-memory.md` — recursively indexed into SQLite FTS5.
 * 5. Active Work (`bots.db` Work Items) & Team shared memory (`_meta/team-memory/<groupId>.md`).
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  appendDailyMemory,
  assertNotWhaleV1Path,
  dailyMemoryRelPath,
  readDailyMemory,
  readTeamMemory as readTeamMemoryFile,
  sha256Hex,
  writeAtomicFile,
  writeTeamMemory as writeTeamMemoryFile,
} from './fs-home.js';
import { withTransaction } from './db.js';
import {
  collectBotIndexableFiles,
  createMemoryFtsAccess,
  defaultDateForSourceFile,
  isIndexableBotSourceFile,
  syncDocumentToFts,
} from './memory-fts.js';
import {
  BotMemoryError,
  LEGACY_MEMORY_ARCHIVE_REL_PATH,
  MEMORY_MIGRATION_REL_PATH,
  MEMORY_SOURCE_SEPARATOR,
  NOTES_LOCK_REL_PATH,
  collectFactEntries,
  formatFactLine,
  isoDate,
  joinLines,
  mergeLegacyMemoryIntoNotes,
  migrateLegacyMemoryToNotes,
  normalizeFactKey,
  parseMemoryLine,
  readMemoryMigrationReceipt,
  readNotesRaw,
  redactSecrets,
  sanitizeFactBody,
  sanitizeSourceLabel,
  splitLines,
  withNotesLock,
  writeNotesRaw,
} from './memory-helpers.js';
import {
  appendJournalEntry,
  drainPendingJournalEvents,
  formatJournalItemLine,
  journalOutboxMarker,
} from './memory-journal.js';
import {
  FORGOTTEN_REL_PATH,
  NOTES_ARCHIVE_REL_PATH,
  NOTES_SOFT_LIMIT_CHARS,
  diffRemovedNoteFacts,
  extractByteLockedSections,
  isForgottenFact,
  readForgottenEntries,
  recordForgottenFacts,
  slimNotesIfNeeded,
  unforgetFact as unforgetFactEntry,
  verifyByteLockedIntegrity,
} from './memory-hygiene.js';

export {
  BotMemoryError,
  FORGOTTEN_REL_PATH,
  LEGACY_MEMORY_ARCHIVE_REL_PATH,
  MEMORY_MIGRATION_REL_PATH,
  MEMORY_SOURCE_SEPARATOR,
  NOTES_ARCHIVE_REL_PATH,
  NOTES_LOCK_REL_PATH,
  NOTES_SOFT_LIMIT_CHARS,
  appendJournalEntry,
  collectBotIndexableFiles,
  drainPendingJournalEvents,
  extractByteLockedSections,
  formatFactLine,
  formatJournalItemLine,
  isForgottenFact,
  journalOutboxMarker,
  mergeLegacyMemoryIntoNotes,
  migrateLegacyMemoryToNotes,
  normalizeFactKey,
  parseMemoryLine,
  readForgottenEntries,
  readMemoryMigrationReceipt,
  readNotesRaw,
  redactSecrets,
  sanitizeFactBody,
  sanitizeSourceLabel,
  verifyByteLockedIntegrity,
  withNotesLock,
  writeNotesRaw,
};

const COMPACTION_STATE_FILE = 'bot-compaction-state.json';

/** @param {string} botId @param {string} sessionId */
function compactionKey(botId, sessionId) {
  return `${String(botId ?? '').trim()}::${String(sessionId ?? '').trim()}`;
}

/** @param {string} filePath */
function readCompactionStore(filePath) {
  if (!fs.existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** @param {string} filePath @param {Record<string, any>} data */
function writeCompactionStore(filePath, data) {
  writeAtomicFile(filePath, `${JSON.stringify(data, null, 2)}\n`, { fsync: true });
}

/**
 * Create the Capy five-way Bot Memory Service bound to `_meta` root and optional SQLite `db`.
 * @param {{ metaRoot: string, db?: any, ctx?: any, now?: () => number }} options
 */
export function createMemoryService({ metaRoot, db = null, ctx = null, now = () => Date.now() }) {
  void ctx;
  if (!metaRoot) throw new BotMemoryError('invalid_argument', 'metaRoot is required');
  const compactionFile = path.join(metaRoot, COMPACTION_STATE_FILE);

  const { syncBotFile, indexBotMemory, indexTeamMemory, indexProjectMemory, searchMemory: searchFtsMemory } = createMemoryFtsAccess({
    db, metaRoot, readNotesRaw, readTeamMemoryFile, now,
  });

  /** @param {any} prev @param {string | undefined} id @param {number | undefined} seq */
  function replayedCompaction(prev, id, seq) {
    // A successful end may be replayed after the matching read or after a later compaction.
    return prev && id && (id === prev.compactionId || (seq != null && seq <= prev.seq));
  }

  /**
   * Persist a post-compaction first-read obligation for `(botId, sessionId, compactionGeneration)`.
   * @param {{ botId: string, sessionId: string, compactionGeneration?: number | null, compactionId?: string, seq?: number, at?: number }} params
   */
  function recordCompaction({ botId, sessionId, compactionGeneration = null, compactionId, seq, at = now() }) {
    const cleanBot = String(botId ?? '').trim();
    const cleanSession = String(sessionId ?? '').trim();
    if (!cleanBot || !cleanSession) {
      throw new BotMemoryError('invalid_argument', 'botId and sessionId are required for recordCompaction');
    }
    const store = readCompactionStore(compactionFile);
    const key = compactionKey(cleanBot, cleanSession);
    const prev = store[key] && typeof store[key] === 'object' ? store[key] : null;
    if (replayedCompaction(prev, compactionId, seq)) return prev;
    const prevGen = Number(prev?.compactionGeneration ?? 0);
    const nextGen = Number.isInteger(compactionGeneration) && Number(compactionGeneration) > 0
      ? Math.max(prevGen, Number(compactionGeneration))
      : prevGen + 1;
    const clearedGen = Number(prev?.clearedGeneration ?? 0);
    const mustReadNotes = nextGen > clearedGen;
    const nextEntry = {
      ...prev,
      botId: cleanBot,
      sessionId: cleanSession,
      compactionGeneration: nextGen,
      clearedGeneration: clearedGen,
      mustReadNotes,
      compactedAt: at,
      ...(compactionId ? { compactionId, seq } : {}),
    };
    store[key] = nextEntry;
    writeCompactionStore(compactionFile, store);
    return nextEntry;
  }

  /**
   * Read the persisted post-compaction first-read obligation for `(botId, sessionId)`.
   * @param {{ botId: string, sessionId: string }} params
   */
  function getCompactionReadObligation({ botId, sessionId }) {
    const cleanBot = String(botId ?? '').trim();
    const cleanSession = String(sessionId ?? '').trim();
    if (!cleanBot || !cleanSession) {
      return { required: false, botId: cleanBot, sessionId: cleanSession, compactionGeneration: 0, compactedAt: null };
    }
    const store = readCompactionStore(compactionFile);
    const entry = store[compactionKey(cleanBot, cleanSession)];
    if (!entry || typeof entry !== 'object') {
      return { required: false, botId: cleanBot, sessionId: cleanSession, compactionGeneration: 0, compactedAt: null };
    }
    const gen = Number(entry.compactionGeneration ?? 0);
    const cleared = Number(entry.clearedGeneration ?? 0);
    const required = Boolean(entry.mustReadNotes === true && gen > cleared);
    return {
      required,
      botId: cleanBot,
      sessionId: cleanSession,
      compactionGeneration: gen,
      clearedGeneration: cleared,
      compactedAt: Number(entry.compactedAt ?? 0) || null,
    };
  }

  /**
   * Clear the post-compaction first-read obligation ONLY when `compactionGeneration`
   * strictly matches the persisted `record.compactionGeneration`.
   * @param {{ botId: string, sessionId: string, compactionGeneration?: number | null, at?: number }} params
   */
  function markNotesRead({ botId, sessionId, compactionGeneration = null, at = now() }) {
    const cleanBot = String(botId ?? '').trim();
    const cleanSession = String(sessionId ?? '').trim();
    if (!cleanBot || !cleanSession) {
      return { cleared: false, botId: cleanBot, sessionId: cleanSession, compactionGeneration: 0, mustReadNotes: false };
    }
    const store = readCompactionStore(compactionFile);
    const key = compactionKey(cleanBot, cleanSession);
    const entry = store[key];
    if (!entry || typeof entry !== 'object') {
      return { cleared: false, botId: cleanBot, sessionId: cleanSession, compactionGeneration: 0, mustReadNotes: false };
    }
    const currentGen = Number(entry.compactionGeneration ?? 0);
    const clearedGen = Number(entry.clearedGeneration ?? 0);
    if (!Number.isInteger(compactionGeneration) || Number(compactionGeneration) !== currentGen) {
      const stillRequired = Boolean(entry.mustReadNotes === true && currentGen > clearedGen);
      return {
        cleared: false,
        reason: 'generation_mismatch',
        botId: cleanBot,
        sessionId: cleanSession,
        compactionGeneration: currentGen,
        requestedGeneration: compactionGeneration,
        clearedGeneration: clearedGen,
        mustReadNotes: stillRequired,
      };
    }
    const nextCleared = Math.max(clearedGen, currentGen);
    store[key] = {
      ...entry,
      clearedGeneration: nextCleared,
      mustReadNotes: false,
      clearedAt: at,
    };
    writeCompactionStore(compactionFile, store);
    return {
      cleared: true,
      botId: cleanBot,
      sessionId: cleanSession,
      compactionGeneration: currentGen,
      clearedGeneration: nextCleared,
      mustReadNotes: false,
    };
  }

  /** @param {string} botId */
  function clearBotCompactionState(botId) {
    const cleanBot = String(botId ?? '').trim();
    if (!cleanBot || !fs.existsSync(compactionFile)) return 0;
    const store = readCompactionStore(compactionFile);
    let removed = 0;
    for (const [k, v] of Object.entries(store)) {
      if (v?.botId === cleanBot || k.startsWith(`${cleanBot}::`)) {
        delete store[k];
        removed += 1;
      }
    }
    if (removed > 0) writeCompactionStore(compactionFile, store);
    return removed;
  }

  /**
   * Read `<homeDir>/NOTES.md` on demand and clear any pending post-compaction read obligation
   * for `(botId, sessionId)` at the matching generation.
   * @param {{ botId?: string | null, homeDir: string, sessionId?: string | null, compactionGeneration?: number | null, at?: number }} params
   */
  function readNotes({ botId = null, homeDir, sessionId = null, compactionGeneration = null, at = now() }) {
    assertNotWhaleV1Path(homeDir);
    const filePath = path.join(homeDir, 'NOTES.md');
    const exists = fs.existsSync(filePath);
    const text = exists ? fs.readFileSync(filePath, 'utf8') : '';
    let obligation = null;
    if (botId && sessionId) {
      const targetGen = compactionGeneration ?? getCompactionReadObligation({ botId, sessionId }).compactionGeneration;
      if (targetGen > 0) {
        obligation = markNotesRead({ botId, sessionId, compactionGeneration: targetGen, at });
      }
    }
    return { path: filePath, exists, text, signature: sha256Hex(text), obligation };
  }

  /**
   * Atomically write `<homeDir>/NOTES.md` and incrementally update FTS5.
   * When `recordForgotten !== false`, removed fact lines are tombstoned in `memory/forgotten.md`.
   * @param {{ botId?: string | null, homeDir: string, content: string, at?: number, recordForgotten?: boolean, _lockHeld?: boolean }} params
   */
  function writeNotes({ botId = null, homeDir, content, at = now(), recordForgotten = true, _lockHeld = false }) {
    if (typeof content !== 'string') {
      throw new BotMemoryError('invalid_argument', 'NOTES.md content must be a string');
    }
    let forgottenAdded = 0;
    if (recordForgotten !== false) {
      const prevText = readNotesRaw(homeDir);
      const removed = diffRemovedNoteFacts(prevText, content);
      if (removed.length > 0) {
        forgottenAdded = recordForgottenFacts(homeDir, removed, { at }).addedCount;
      }
    }
    if (_lockHeld) {
      assertNotWhaleV1Path(homeDir);
      fs.mkdirSync(homeDir, { recursive: true });
      writeAtomicFile(path.join(homeDir, 'NOTES.md'), content, { fsync: true });
    } else {
      writeNotesRaw(homeDir, content);
    }
    if (db && botId) {
      syncDocumentToFts(db, {
        scope: 'bot', scopeId: String(botId), botId: String(botId), sourceFile: 'NOTES.md', content, at,
      });
    }
    return {
      path: path.join(homeDir, 'NOTES.md'),
      signature: sha256Hex(content),
      bytes: Buffer.byteLength(content, 'utf8'),
      forgottenAdded,
    };
  }

  /**
   * Append a durable note line into `NOTES.md` and update FTS5.
   * Respects `memory/forgotten.md` unless `allowForgotten` is true.
   * @param {{ botId: string, homeDir: string, text: string, date?: string | null, sourceLabel?: string | null, allowForgotten?: boolean, at?: number }} params
   */
  function addFact({ botId, homeDir, text, date = null, sourceLabel = null, allowForgotten = false, at = now() }) {
    const body = sanitizeFactBody(text);
    if (!body) throw new BotMemoryError('invalid_argument', 'Note text cannot be empty');
    const redacted = redactSecrets(body).text;
    if (allowForgotten !== true && isForgottenFact(homeDir, redacted)) {
      return {
        added: false,
        deduplicated: false,
        skipped: true,
        reason: 'forgotten',
        path: path.join(homeDir, 'NOTES.md'),
        text: redacted,
      };
    }
    const lines = splitLines(readNotesRaw(homeDir));
    const line = formatFactLine({ bullet: '- ', date: date ?? isoDate(at), body: redacted, source: sourceLabel });
    lines.push(line);
    writeNotes({ botId, homeDir, content: joinLines(lines), at, recordForgotten: false });
    return { added: true, line };
  }

  /**
   * Edit an existing line in `NOTES.md` and update FTS5.
   * @param {{ botId: string, homeDir: string, match: string, nextText: string, date?: string | null, at?: number }} params
   */
  function editFact({ botId, homeDir, match, nextText, date = null, at = now() }) {
    const body = sanitizeFactBody(nextText);
    if (!body) throw new BotMemoryError('invalid_argument', 'nextText cannot be empty');
    const matchKey = normalizeFactKey(parseMemoryLine(`- ${String(match ?? '').trim()}`).body);
    const lines = splitLines(readNotesRaw(homeDir));
    const facts = collectFactEntries(lines);
    const found = facts.find((f) => f.raw.trim() === String(match ?? '').trim() || f.key === matchKey);
    if (!found) throw new BotMemoryError('not_found', `Note not found: ${match}`);
    const oldLine = lines[found.index];
    const newLine = formatFactLine({
      bullet: found.bullet || '- ',
      date: date ?? found.date ?? isoDate(at),
      body: redactSecrets(body).text,
      source: found.source,
    });
    lines[found.index] = newLine;
    writeNotes({ botId, homeDir, content: joinLines(lines), at });
    return { oldLine, newLine };
  }

  /**
   * Two-phase atomic migration from legacy `MEMORY.md` -> `NOTES.md` with post-migration FTS refresh.
   * @param {{ botId?: string | null, homeDir: string, at?: number, _testHooks?: any }} params
   */
  function migrateLegacyMemory({ botId = null, homeDir, at = now(), _testHooks = undefined }) {
    const res = migrateLegacyMemoryToNotes({ homeDir, at, _testHooks });
    if (res?.migrated && db && botId) {
      indexBotMemory({ botId: String(botId), homeDir, at });
    }
    return res;
  }

  /** @param {any} targetDb @param {string} botId @param {string} homeDir @param {string[]} touchedFiles @param {number} at */
  function syncTouchedJournalFiles(targetDb, botId, homeDir, touchedFiles, at) {
    /** @type {Array<{ relPath: string, content: string, defaultDate: string | null }>} */
    const docs = [];
    for (const filePath of touchedFiles) {
      const relPath = path.relative(homeDir, filePath).replace(/\\/gu, '/');
      if (!isIndexableBotSourceFile(relPath)) continue;
      try {
        const st = fs.lstatSync(filePath);
        if (!st.isFile() || st.isSymbolicLink()) continue;
        docs.push({
          relPath,
          content: fs.readFileSync(filePath, 'utf8'),
          defaultDate: defaultDateForSourceFile(relPath),
        });
      } catch { /* skip missing/unreadable journal file */ }
    }
    if (docs.length === 0) return false;
    withTransaction(targetDb, () => {
      for (const doc of docs) {
        syncDocumentToFts(targetDb, {
          scope: 'bot',
          scopeId: botId,
          botId,
          sourceFile: doc.relPath,
          content: doc.content,
          defaultDate: doc.defaultDate,
          at,
        });
      }
    });
    return true;
  }

  /**
   * Drain unprojected `bot_journal_outbox` rows into `memory/journal/YYYY-MM.md` and incrementally refresh FTS5.
   * @param {{ db?: any, botHome?: string | null, botId?: string | null, resolveBotHome?: ((botId: string) => string | null) | null, at?: number }} [params]
   */
  function drainJournalOutbox(params = {}) {
    const targetDb = params.db ?? db;
    const at = params.at ?? now();
    const res = drainPendingJournalEvents({
      db: targetDb,
      botHome: params.botHome ?? null,
      botId: params.botId ?? null,
      resolveBotHome: params.resolveBotHome ?? null,
      at,
    });
    if (res.appended > 0 && targetDb && params.botId && params.botHome) {
      const touched = Array.isArray(res.files) ? res.files : [];
      if (!syncTouchedJournalFiles(targetDb, String(params.botId), params.botHome, touched, at)) {
        indexBotMemory({ botId: String(params.botId), homeDir: params.botHome, at });
      }
    }
    return res;
  }

  /**
   * Unified memory search over local SQLite FTS5 indexes (bot, team, and workspace/project scopes).
   * @param {{ botId?: string | null, query?: string, scope?: string | null, groupId?: string | null, projectId?: string | null, limit?: number, at?: number }} [args]
   */
  function searchMemory(args = {}) {
    return searchFtsMemory(args);
  }

  /** @param {{ botId?: string, homeDir: string, text: string, date?: string | null, sourceLabel?: string | null, at?: number }} args */
  function appendDailyLog({ botId, homeDir, text, date = null, sourceLabel = null, at = now() }) {
    const body = sanitizeFactBody(text);
    if (!body) throw new BotMemoryError('invalid_argument', 'Daily log text cannot be empty');
    const dateStr = typeof date === 'string' && date.trim() ? date.trim() : isoDate(at);
    const line = formatFactLine({ bullet: '- ', date: dateStr, body, source: sourceLabel });
    const res = appendDailyMemory(homeDir, line, { date: dateStr, botId });
    const relPath = dailyMemoryRelPath(dateStr);
    if (db && botId) {
      syncDocumentToFts(db, {
        scope: 'bot', scopeId: String(botId), botId: String(botId), sourceFile: relPath,
        content: readDailyMemory(homeDir, dateStr), defaultDate: dateStr, at,
      });
    }
    return { path: res.path, relPath, line: res.line, date: dateStr };
  }

  /** @param {{ homeDir: string, date?: string | null, at?: number }} args */
  function readDailyLog({ homeDir, date = null, at = now() }) {
    const dateStr = typeof date === 'string' && date.trim() ? date.trim() : isoDate(at);
    const content = readDailyMemory(homeDir, dateStr);
    return { date: dateStr, relPath: dailyMemoryRelPath(dateStr), content, lines: splitLines(content) };
  }

  /** @param {{ botId?: string, homeDir: string, facts?: string[], summary?: string, date?: string | null, sourceLabel?: string | null, at?: number }} args */
  function flushBeforeCompaction({ botId, homeDir, facts = [], summary = '', date = null, sourceLabel = 'compaction-flush', at = now() }) {
    const dateStr = typeof date === 'string' && date.trim() ? date.trim() : isoDate(at);
    const existing = readDailyLog({ homeDir, date: dateStr, at });
    const existingKeys = new Set(collectFactEntries(existing.lines).map((f) => f.key));
    const candidates = [
      ...(Array.isArray(facts) ? facts : []),
      ...(typeof summary === 'string' && summary.trim() ? [summary.trim()] : []),
    ];
    const writtenLines = [];
    for (const raw of candidates) {
      const cleaned = redactSecrets(sanitizeFactBody(raw)).text;
      const key = normalizeFactKey(cleaned);
      if (!key || existingKeys.has(key) || isForgottenFact(homeDir, cleaned)) continue;
      existingKeys.add(key);
      const line = formatFactLine({ bullet: '- ', date: dateStr, body: cleaned, source: sourceLabel });
      const res = appendDailyMemory(homeDir, line, { date: dateStr, botId });
      writtenLines.push(res.line);
    }
    const relPath = dailyMemoryRelPath(dateStr);
    if (writtenLines.length > 0 && db && botId) {
      syncDocumentToFts(db, {
        scope: 'bot',
        scopeId: String(botId),
        botId: String(botId),
        sourceFile: relPath,
        content: readDailyMemory(homeDir, dateStr),
        defaultDate: dateStr,
        at,
      });
    }
    return { ok: true, date: dateStr, relPath, flushedCount: writtenLines.length, lines: writtenLines };
  }

  /** @param {string} groupId */
  function readTeamMemory(groupId) {
    const content = readTeamMemoryFile(metaRoot, groupId);
    return { groupId: String(groupId), content, lines: splitLines(content) };
  }

  /** @param {string} groupId @param {string} content @param {{ at?: number }} [opts] */
  function writeTeamMemory(groupId, content, { at = now() } = {}) {
    const res = writeTeamMemoryFile(metaRoot, groupId, content);
    const indexed = indexTeamMemory({ groupId, content, at });
    return { groupId: String(groupId), path: res.path, bytes: res.bytes, indexed };
  }

  /** @param {{ homeDir: string }} params */
  function readForgotten({ homeDir }) {
    return readForgottenEntries(homeDir);
  }

  /** @param {{ homeDir: string, match: string }} params */
  function unforgetFact({ homeDir, match }) {
    return unforgetFactEntry(homeDir, match);
  }

  /** @param {{ botId?: string | null, homeDir: string, softLimitChars?: number, at?: number }} params */
  function slimNotes({ botId = null, homeDir, softLimitChars = NOTES_SOFT_LIMIT_CHARS, at = now() }) {
    return slimNotesIfNeeded({ botId, homeDir, softLimitChars, at, writeNotesFn: writeNotes });
  }

  return {
    readNotes,
    writeNotes,
    addFact,
    editFact,
    readForgotten,
    unforgetFact,
    slimNotes,
    migrateLegacyMemory,
    recordCompaction,
    getCompactionReadObligation,
    markNotesRead,
    clearBotCompactionState,
    appendJournalEntry,
    drainPendingJournalEvents: drainJournalOutbox,
    syncBotFile,
    indexBotMemory,
    indexTeamMemory,
    indexProjectMemory,
    searchMemory,
    appendDailyLog,
    readDailyLog,
    flushBeforeCompaction,
    readTeamMemory,
    writeTeamMemory,
  };
}
