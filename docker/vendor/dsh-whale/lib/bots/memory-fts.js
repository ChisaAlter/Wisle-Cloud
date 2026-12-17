/**
 * SQLite FTS5 recursive indexing and BM25 x time-decay memory search for Capy five-way routing.
 *
 * Recursively scans:
 * - `NOTES.md`
 * - `memory/**` (including `memory/journal/YYYY-MM.md`, `memory/legacy-memory.md`, daily logs)
 * - `reports/**`
 * - `decisions/**`
 *
 * Preserves existing `scope IN ('bot','team','project')` SQLite CHECK constraint without
 * requiring an FTS table rebuild.
 */
import fs from 'node:fs';
import path from 'node:path';
import { withTransaction } from './db.js';
import { DECISIONS_TSV_HEADER, assertNotWhaleV1Path, sha256Hex } from './fs-home.js';
import { parseMemoryLine, readNotesRaw, splitLines } from './memory-helpers.js';

const DAILY_FILE_DATE_RE = /^memory\/(\d{4}-\d{2}-\d{2})\.md$/u;
const JOURNAL_FILE_MONTH_RE = /^memory\/journal\/(\d{4}-\d{2})\.md$/u;
const INDEXABLE_TEXT_EXT_RE = /\.(?:md|txt|tsv)$/iu;
const INDEXABLE_DIR_PREFIXES = Object.freeze(['memory/', 'reports/', 'decisions/']);
const FTS_DELETE_BATCH_SIZE = 200;
const DAY_MS = 24 * 60 * 60 * 1000;
const DECAY_HALF_LIFE_DAYS = 60;
const MAX_QUERY_TOKENS = 16;
const MAX_TOKEN_CHARS = 128;
const MAX_RECURSION_DEPTH = 8;

/** @param {string} relPath */
function normalizeBotRelPath(relPath) {
  return String(relPath ?? '').replace(/\\/gu, '/').replace(/^\.\//u, '').trim();
}

/**
 * Determine whether a bot-home-relative path is eligible for SQLite FTS5 indexing.
 * @param {string} relPath
 * @returns {boolean}
 */
export function isIndexableBotSourceFile(relPath) {
  const norm = normalizeBotRelPath(relPath);
  if (!norm || norm === 'memory/archive.md') return false;
  if (norm === 'NOTES.md') return true;
  if (norm.startsWith('/') || norm.split('/').some((seg) => !seg || seg === '.' || seg === '..')) return false;
  if (!INDEXABLE_DIR_PREFIXES.some((prefix) => norm.startsWith(prefix))) return false;
  return INDEXABLE_TEXT_EXT_RE.test(norm);
}

/**
 * Derive default ISO fact date from a bot-home-relative source path.
 * @param {string} relPath
 * @returns {string | null}
 */
export function defaultDateForSourceFile(relPath) {
  const norm = normalizeBotRelPath(relPath);
  const dailyMatch = DAILY_FILE_DATE_RE.exec(norm);
  if (dailyMatch) return dailyMatch[1];
  const journalMatch = JOURNAL_FILE_MONTH_RE.exec(norm);
  return journalMatch ? `${journalMatch[1]}-01` : null;
}

/** @param {any} db @param {string[]} entryIds */
function deleteFtsEntriesInBatches(db, entryIds) {
  if (entryIds.length === 0) return;
  if (entryIds.length === 1) {
    db.prepare('DELETE FROM memory_fts WHERE entry_id = ?').run(entryIds[0]);
    return;
  }
  for (let i = 0; i < entryIds.length; i += FTS_DELETE_BATCH_SIZE) {
    const batch = entryIds.slice(i, i + FTS_DELETE_BATCH_SIZE);
    const placeholders = batch.map(() => '?').join(', ');
    db.prepare(`DELETE FROM memory_fts WHERE entry_id IN (${placeholders})`).run(...batch);
  }
}

/** @param {string} content @param {{ scope: string, scopeId: string, sourceFile: string, defaultDate?: string | null }} opts */
function extractIndexableEntries(content, { scope, scopeId, sourceFile, defaultDate = null }) {
  const entries = [];
  const seen = new Set();
  const isTsv = sourceFile.toLowerCase().endsWith('.tsv');
  for (const line of splitLines(content)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (isTsv && trimmed === DECISIONS_TSV_HEADER) continue;
    let body = trimmed;
    let factDate = defaultDate;
    if (isTsv) {
      const cols = line.split('\t').map((c) => c.trim());
      const isoMatch = /^(\d{4}-\d{2}-\d{2})/u.exec(cols[0] ?? '');
      if (isoMatch) factDate = isoMatch[1];
      body = cols.filter(Boolean).join(' | ');
    } else {
      const parsed = parseMemoryLine(line);
      body = parsed.isFact ? parsed.body : trimmed;
      factDate = parsed.date ?? defaultDate;
    }
    if (!body) continue;
    const lineHash = sha256Hex(`${factDate ?? ''}|${body}`);
    const entryId = `${scope}:${scopeId}:${sourceFile}:${lineHash.slice(0, 16)}`;
    if (seen.has(entryId)) continue;
    seen.add(entryId);
    entries.push({ entryId, lineHash, factDate, body });
  }
  return entries;
}

/** @param {any} db @param {{ scope: string, scopeId: string, botId: string | null, sourceFile: string, content: string, defaultDate?: string | null, at: number }} params */
export function syncDocumentToFts(db, params) {
  if (!db) return { inserted: 0, deleted: 0, total: 0 };
  const { scope, scopeId, botId, sourceFile, content, defaultDate = null, at } = params;
  const desired = extractIndexableEntries(content, { scope, scopeId, sourceFile, defaultDate });
  const desiredMap = new Map(desired.map((e) => [e.entryId, e]));

  return withTransaction(db, () => {
    const existingRows = db.prepare(
      'SELECT entry_id, line_hash FROM memory_index_meta WHERE scope = ? AND scope_id = ? AND source_file = ?',
    ).all(scope, scopeId, sourceFile);
    const existingMap = new Map(existingRows.map((/** @type {any} */ r) => [String(r.entry_id), String(r.line_hash)]));

    const delMeta = db.prepare('DELETE FROM memory_index_meta WHERE entry_id = ?');
    const insMeta = db.prepare(
      'INSERT INTO memory_index_meta (entry_id, scope, scope_id, bot_id, source_file, line_hash, fact_date, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    );
    const insFts = db.prepare(
      'INSERT INTO memory_fts (entry_id, scope, scope_id, bot_id, source_file, fact_date, body) VALUES (?, ?, ?, ?, ?, ?, ?)',
    );

    /** @type {string[]} */
    const toDelete = [];
    for (const [entryId, oldHash] of existingMap.entries()) {
      const next = desiredMap.get(entryId);
      if (!next || next.lineHash !== oldHash) {
        delMeta.run(entryId);
        toDelete.push(entryId);
      }
    }
    deleteFtsEntriesInBatches(db, toDelete);
    const deleted = toDelete.length;

    let inserted = 0;
    for (const item of desired) {
      if (existingMap.get(item.entryId) === item.lineHash) continue;
      insMeta.run(item.entryId, scope, scopeId, botId, sourceFile, item.lineHash, item.factDate, at);
      insFts.run(item.entryId, scope, scopeId, botId, sourceFile, item.factDate, item.body);
      inserted += 1;
    }
    return { inserted, deleted, total: desired.length };
  });
}

/** @param {string} query */
function tokenizeQuery(query) {
  return String(query ?? '')
    .replace(/["*^():+-]/gu, ' ')
    .split(/\s+/u)
    .map((t) => t.trim().slice(0, MAX_TOKEN_CHARS))
    .filter(Boolean)
    .slice(0, MAX_QUERY_TOKENS);
}

/** @param {string} value */
function escapeLikePattern(value) {
  return value.replace(/([%_\\])/gu, '\\$1');
}

/** @param {string | null} factDate @param {number} updatedAt @param {number} at */
function computeTimeDecay(factDate, updatedAt, at) {
  let refMs = updatedAt;
  if (typeof factDate === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(factDate)) {
    const parsed = Date.parse(`${factDate}T00:00:00Z`);
    if (Number.isFinite(parsed)) refMs = parsed;
  }
  const ageDays = Math.max(0, (at - refMs) / DAY_MS);
  return Math.pow(0.5, ageDays / DECAY_HALF_LIFE_DAYS);
}

/** @param {{ botId?: string | null, scope?: string | null, groupId?: string | null, projectId?: string | null, excludeProject?: boolean }} filters */
function buildSearchScopeWhere({ botId = null, scope = null, groupId = null, projectId = null, excludeProject = false }) {
  const s = typeof scope === 'string' ? scope.trim().toLowerCase() : '';
  if (s === 'bot') {
    return botId ? { sql: "m.scope = 'bot' AND m.scope_id = ?", params: [String(botId)] } : { sql: "m.scope = 'bot'", params: [] };
  }
  if (s === 'team') {
    return groupId ? { sql: "m.scope = 'team' AND m.scope_id = ?", params: [String(groupId)] } : { sql: "m.scope = 'team'", params: [] };
  }
  if (s === 'project') {
    return projectId ? { sql: "m.scope = 'project' AND m.scope_id = ?", params: [String(projectId)] } : { sql: "m.scope = 'project'", params: [] };
  }
  const branches = [];
  const params = [];
  if (botId) { branches.push("(m.scope = 'bot' AND m.scope_id = ?)"); params.push(String(botId)); }
  if (groupId) { branches.push("(m.scope = 'team' AND m.scope_id = ?)"); params.push(String(groupId)); }
  if (projectId && !excludeProject) { branches.push("(m.scope = 'project' AND m.scope_id = ?)"); params.push(String(projectId)); }
  if (branches.length === 0) {
    return excludeProject ? { sql: "m.scope != 'project'", params: [] } : { sql: '1 = 1', params: [] };
  }
  return { sql: `(${branches.join(' OR ')})`, params };
}

/** @param {any} db @param {string[]} tokens @param {{ sql: string, params: any[] }} scopeWhere @param {number} safeLimit */
function queryMemoryFtsRows(db, tokens, scopeWhere, safeLimit) {
  const matchExpr = tokens.map((t) => `"${t}"*`).join(' ');
  const selectCols = 'm.entry_id, m.scope, m.scope_id, m.bot_id, m.source_file, m.fact_date, m.updated_at, f.body';
  try {
    const ftsRows = db.prepare(
      `SELECT ${selectCols}, bm25(memory_fts) AS rank FROM memory_fts f JOIN memory_index_meta m ON m.entry_id = f.entry_id WHERE memory_fts MATCH ? AND ${scopeWhere.sql} LIMIT ?`,
    ).all(matchExpr, ...scopeWhere.params, safeLimit * 4);
    if (ftsRows.length > 0) return ftsRows;
  } catch {
    // Fall through to bounded LIKE search on syntax mismatch.
  }
  const likeClauses = tokens.map(() => "f.body LIKE ? ESCAPE '\\'").join(' AND ');
  const likeParams = tokens.map((t) => `%${escapeLikePattern(t)}%`);
  try {
    return db.prepare(
      `SELECT ${selectCols}, -1.0 AS rank FROM memory_fts f JOIN memory_index_meta m ON m.entry_id = f.entry_id WHERE ${likeClauses} AND ${scopeWhere.sql} LIMIT ?`,
    ).all(...likeParams, ...scopeWhere.params, safeLimit * 4);
  } catch {
    return [];
  }
}

/**
 * Recursively collect indexable text files under `dirPath` without following symlinks.
 * @param {string} rootDir
 * @param {string} relPrefix
 * @param {Array<{ relPath: string, fullPath: string, defaultDate: string | null }>} out
 * @param {number} [depth]
 */
function collectRecursiveFiles(rootDir, relPrefix, out, depth = 0) {
  if (depth > MAX_RECURSION_DEPTH || !fs.existsSync(rootDir)) return;
  let rootStat;
  try { rootStat = fs.lstatSync(rootDir); } catch { return; }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) return;

  for (const name of fs.readdirSync(rootDir).sort()) {
    const fullPath = path.join(rootDir, name);
    let stat;
    try { stat = fs.lstatSync(fullPath); } catch { continue; }
    if (stat.isSymbolicLink()) continue;
    const relPath = `${relPrefix}/${name}`;
    if (stat.isDirectory()) {
      collectRecursiveFiles(fullPath, relPath, out, depth + 1);
      continue;
    }
    if (!stat.isFile()) continue;
    if (!isIndexableBotSourceFile(relPath)) continue;
    out.push({
      relPath,
      fullPath,
      defaultDate: defaultDateForSourceFile(relPath),
    });
  }
}

/**
 * Collect all indexable Bot Home documents for recursive FTS5 indexing:
 * `NOTES.md`, `memory/**` (including `memory/journal/YYYY-MM.md`, `memory/legacy-memory.md`),
 * `reports/**`, and `decisions/**`.
 * @param {string} homeDir
 */
export function collectBotIndexableFiles(homeDir) {
  assertNotWhaleV1Path(homeDir);
  /** @type {Array<{ relPath: string, fullPath: string, defaultDate: string | null }>} */
  const files = [];
  for (const dirName of ['memory', 'reports', 'decisions']) {
    collectRecursiveFiles(path.join(homeDir, dirName), dirName, files, 0);
  }
  return files;
}

/** @param {any} db @param {string} botId */
function listIndexedBotSourceFiles(db, botId) {
  try {
    const rows = db.prepare(
      "SELECT DISTINCT source_file FROM memory_index_meta WHERE scope = 'bot' AND scope_id = ?",
    ).all(botId);
    return rows.map((/** @type {any} */ r) => String(r.source_file));
  } catch {
    return [];
  }
}

/** @param {{ db: any, metaRoot: string, readNotesRaw?: (homeDir: string) => string, readMemoryRaw?: (homeDir: string) => string, readTeamMemoryFile: (metaRoot: string, groupId: string) => string, now: () => number }} deps */
export function createMemoryFtsAccess({ db, metaRoot, readNotesRaw: readNotesFn, readMemoryRaw: legacyReadFn, readTeamMemoryFile, now }) {
  const loadNotes = typeof readNotesFn === 'function'
    ? readNotesFn
    : (typeof legacyReadFn === 'function' ? legacyReadFn : readNotesRaw);

  /** @param {string} homeDir @param {string} normRel */
  function readBotSourceFileIfRegular(homeDir, normRel) {
    if (normRel === 'NOTES.md') return loadNotes(homeDir);
    const fullPath = path.join(homeDir, normRel);
    try {
      const st = fs.lstatSync(fullPath);
      if (!st.isFile() || st.isSymbolicLink()) return '';
      return fs.readFileSync(fullPath, 'utf8');
    } catch {
      return '';
    }
  }

  /**
   * Incrementally sync a single bot source file into FTS5 without scanning other directories.
   * Reuses in-memory `content` when provided, avoiding redundant disk reads.
   * @param {{ botId: string, homeDir: string, relPath: string, content?: string | null, at?: number }} args
   */
  function syncBotFile({ botId, homeDir, relPath, content = null, at = now() }) {
    if (!db || !botId || !homeDir) return { inserted: 0, deleted: 0, total: 0, skipped: true };
    assertNotWhaleV1Path(homeDir);
    const normRel = normalizeBotRelPath(relPath);
    if (!isIndexableBotSourceFile(normRel)) return { inserted: 0, deleted: 0, total: 0, skipped: true };
    const id = String(botId);
    const text = typeof content === 'string' ? content : readBotSourceFileIfRegular(homeDir, normRel);
    const res = syncDocumentToFts(db, {
      scope: 'bot',
      scopeId: id,
      botId: id,
      sourceFile: normRel,
      content: text,
      defaultDate: defaultDateForSourceFile(normRel),
      at,
    });
    return { ...res, skipped: false };
  }

  /** @param {{ botId: string, homeDir: string, at?: number }} args */
  function indexBotMemory({ botId, homeDir, at = now() }) {
    if (!db || !botId || !homeDir) return { inserted: 0, deleted: 0, total: 0, files: 0 };
    assertNotWhaleV1Path(homeDir);
    const id = String(botId);
    const notesContent = loadNotes(homeDir);
    const diskFiles = collectBotIndexableFiles(homeDir).map((file) => ({
      relPath: file.relPath,
      defaultDate: file.defaultDate,
      content: fs.readFileSync(file.fullPath, 'utf8'),
    }));

    return withTransaction(db, () => {
      const acc = { inserted: 0, deleted: 0, total: 0, files: 0 };
      const seenSourceFiles = new Set(['NOTES.md']);
      const addRes = (/** @type {any} */ res, countFile = true) => {
        acc.inserted += res.inserted;
        acc.deleted += res.deleted;
        acc.total += res.total;
        if (countFile) acc.files += 1;
      };

      addRes(syncDocumentToFts(db, {
        scope: 'bot', scopeId: id, botId: id, sourceFile: 'NOTES.md', content: notesContent, at,
      }), true);

      for (const file of diskFiles) {
        seenSourceFiles.add(file.relPath);
        addRes(syncDocumentToFts(db, {
          scope: 'bot',
          scopeId: id,
          botId: id,
          sourceFile: file.relPath,
          content: file.content,
          defaultDate: file.defaultDate,
          at,
        }), true);
      }

      // Prune stale source files (e.g., retired MEMORY.md or deleted reports).
      for (const prevSourceFile of listIndexedBotSourceFiles(db, id)) {
        if (seenSourceFiles.has(prevSourceFile)) continue;
        addRes(syncDocumentToFts(db, {
          scope: 'bot', scopeId: id, botId: id, sourceFile: prevSourceFile, content: '', at,
        }), false);
      }
      return acc;
    });
  }

  /** @param {{ groupId: string, content?: string | null, at?: number }} args */
  function indexTeamMemory({ groupId, content = null, at = now() }) {
    if (!db || !groupId) return { inserted: 0, deleted: 0, total: 0 };
    const text = typeof content === 'string' ? content : readTeamMemoryFile(metaRoot, groupId);
    return syncDocumentToFts(db, {
      scope: 'team', scopeId: String(groupId), botId: null, sourceFile: `team-memory/${groupId}.md`, content: text, at,
    });
  }

  /** @param {{ projectId: string, content?: string | null, sourceFile?: string, at?: number }} args */
  function indexProjectMemory({ projectId, content = null, sourceFile = 'memory.md', at = now() }) {
    if (!db || !projectId) return { inserted: 0, deleted: 0, total: 0 };
    const text = typeof content === 'string' ? content : '';
    return syncDocumentToFts(db, { scope: 'project', scopeId: String(projectId), botId: null, sourceFile, content: text, at });
  }

  /** @param {{ botId?: string | null, query?: string, scope?: string | null, groupId?: string | null, projectId?: string | null, excludeProject?: boolean, limit?: number, at?: number }} [args] */
  function searchMemory({ botId = null, query = '', scope = null, groupId = null, projectId = null, excludeProject = false, limit = 20, at = now() } = {}) {
    if (!db) return [];
    const tokens = tokenizeQuery(query);
    if (tokens.length === 0) return [];
    const safeLimit = Math.min(100, Math.max(1, Number(limit) || 20));
    const scopeWhere = buildSearchScopeWhere({ botId, scope, groupId, projectId, excludeProject });
    return queryMemoryFtsRows(db, tokens, scopeWhere, safeLimit)
      .map((/** @type {any} */ r) => {
        const bm25 = Math.max(0.1, -Number(r.rank || 0));
        const decay = computeTimeDecay(r.fact_date, Number(r.updated_at ?? at), at);
        return {
          entryId: r.entry_id, scope: r.scope, scopeId: r.scope_id, botId: r.bot_id ?? null,
          sourceFile: r.source_file, factDate: r.fact_date ?? null, body: r.body,
          updatedAt: Number(r.updated_at ?? 0),
          bm25: Number(bm25.toFixed(6)), decay: Number(decay.toFixed(6)), score: Number((bm25 * decay).toFixed(6)),
        };
      })
      .sort((/** @type {any} */ a, /** @type {any} */ b) => b.score - a.score)
      .slice(0, safeLimit);
  }

  return { syncBotFile, indexBotMemory, indexTeamMemory, indexProjectMemory, searchMemory };
}
