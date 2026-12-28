/**
 * Durable Memory Hygiene for Wisle Bots:
 * 1. `memory/forgotten.md` tombstone ledger preventing deleted notes from
 *    being silently re-added by `addFact` or `flushBeforeCompaction`.
 * 2. Fence-aware byte-locked sections (`## 禁止事项`, `## Never`, `## 约定`,
 *    `## Hard Rules`) that must survive `NOTES.md` slimming byte-for-byte.
 * 3. `NOTES.md` soft-limit archiving & slimming (`memory/notes-archive.md`)
 *    without recording archived entries as forgotten tombstones.
 */
import fs from 'node:fs';
import path from 'node:path';
import { assertNotWhaleV1Path, botsRootDir, writeAtomicFile } from './fs-home.js';
import {
  collectFactEntries,
  isoDate,
  joinLines,
  normalizeFactKey,
  parseMemoryLine,
  readNotesRaw,
  sanitizeFactBody,
  splitLines,
  withNotesLock,
} from './memory-helpers.js';

export const FORGOTTEN_REL_PATH = 'memory/forgotten.md';
export const NOTES_ARCHIVE_REL_PATH = 'memory/notes-archive.md';
export const NOTES_SOFT_LIMIT_CHARS = 12_000;
export const BYTE_LOCKED_HEADING_RE = /^##\s+(?:禁止事项|Never|约定|Hard\s+Rules?)\s*$/iu;

const FENCE_OPEN_RE = /^[ ]{0,3}(`{3,}|~{3,})(.*)$/u;
const FENCE_CLOSE_RE = /^[ ]{0,3}(`{3,}|~{3,})[ \t]*$/u;
const H2_HEADING_RE = /^(##\s+.+?)\s*$/u;
const FORGOTTEN_LINE_RE = /^\s*[-*+]\s+(?:\[(\d{4}-\d{2}-\d{2})\]\s+)?(.*)$/u;
const TRAILING_SOURCE_RE = /^(.*?)(?:\s+[—–-]\s+[^—–-]+|\s+\([^()]{1,60}\))$/u;

/**
 * Normalize a note/fact string into the canonical tombstone key matching `addFact`.
 * @param {string} text
 */
export function normalizeForgottenKey(text) {
  let raw = String(text ?? '').trim();
  const bullet = FORGOTTEN_LINE_RE.exec(raw);
  if (bullet) raw = bullet[2].trim();
  raw = raw.replace(/^\[\d{4}-\d{2}-\d{2}\]\s+/u, '').trim();
  const parsed = parseMemoryLine(`- ${raw}`);
  let body = parsed.isFact ? parsed.body : raw;
  const srcMatch = TRAILING_SOURCE_RE.exec(body);
  if (srcMatch && srcMatch[1].trim() && parsed.source === null && /(?:\b(?:from|session|chat|source)\b|记忆|对话)/iu.test(body.slice(srcMatch[1].length))) {
    body = srcMatch[1].trim();
  }
  return normalizeFactKey(body);
}

/**
 * Read and parse `<homeDir>/memory/forgotten.md`.
 * @param {string} homeDir
 */
export function readForgottenEntries(homeDir) {
  assertNotWhaleV1Path(homeDir);
  const filePath = path.join(homeDir, FORGOTTEN_REL_PATH);
  const text = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : '';
  const lines = splitLines(text);
  /** @type {Array<{ line: string, date: string | null, body: string, key: string }>} */
  const entries = [];
  /** @type {Set<string>} */
  const keys = new Set();
  for (const line of lines) {
    const match = FORGOTTEN_LINE_RE.exec(line);
    if (!match) continue;
    const date = match[1] ?? null;
    const body = sanitizeFactBody(match[2]);
    const key = normalizeForgottenKey(body);
    if (!body || !key || keys.has(key)) continue;
    keys.add(key);
    entries.push({ line, date, body, key });
  }
  return { path: filePath, text, entries, keys };
}

/**
 * Return whether a candidate fact body matches a tombstoned entry in `memory/forgotten.md`.
 * @param {string} homeDir
 * @param {string} text
 */
export function isForgottenFact(homeDir, text) {
  const key = normalizeForgottenKey(text);
  if (!key) return false;
  return readForgottenEntries(homeDir).keys.has(key);
}

/** @param {Array<{ date: string | null, body: string }>} entries */
function formatForgottenDocument(entries) {
  if (entries.length === 0) return '';
  const lines = [
    '# Forgotten Notes',
    '',
    ...entries.map((entry) => `- ${entry.date ? `[${entry.date}] ` : ''}${entry.body}`),
  ];
  return joinLines(lines);
}

/**
 * Append newly removed note fact bodies into `<homeDir>/memory/forgotten.md` atomically.
 * @param {string} homeDir
 * @param {string[]} bodies
 * @param {{ at?: number }} [opts]
 */
export function recordForgottenFacts(homeDir, bodies, { at = Date.now() } = {}) {
  assertNotWhaleV1Path(homeDir);
  const current = readForgottenEntries(homeDir);
  const dateStr = isoDate(at);
  const nextEntries = current.entries.map((e) => ({ date: e.date, body: e.body, key: e.key }));
  let addedCount = 0;
  for (const raw of Array.isArray(bodies) ? bodies : []) {
    const body = sanitizeFactBody(raw);
    const key = normalizeForgottenKey(body);
    if (!body || !key || current.keys.has(key)) continue;
    current.keys.add(key);
    nextEntries.push({ date: dateStr, body, key });
    addedCount += 1;
  }
  if (addedCount > 0) {
    fs.mkdirSync(path.dirname(current.path), { recursive: true });
    writeAtomicFile(current.path, formatForgottenDocument(nextEntries), { fsync: true });
  }
  return { addedCount, totalCount: nextEntries.length, entries: nextEntries };
}

/**
 * Diff fact bodies removed between `prevContent` and `nextContent`.
 * @param {string} prevContent
 * @param {string} nextContent
 */
export function diffRemovedNoteFacts(prevContent, nextContent) {
  const prevFacts = collectFactEntries(splitLines(prevContent));
  const nextKeys = new Set(collectFactEntries(splitLines(nextContent)).map((f) => normalizeForgottenKey(f.body)));
  /** @type {string[]} */
  const removed = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const fact of prevFacts) {
    const key = normalizeForgottenKey(fact.body);
    if (!key || nextKeys.has(key) || seen.has(key)) continue;
    seen.add(key);
    removed.push(fact.body);
  }
  return removed;
}

/**
 * Remove matching tombstone entries from `<homeDir>/memory/forgotten.md` so they can be learned again.
 * @param {string} homeDir
 * @param {string} match
 */
export function unforgetFact(homeDir, match) {
  assertNotWhaleV1Path(homeDir);
  const target = String(match ?? '').trim();
  const targetKey = normalizeForgottenKey(target);
  const lower = target.toLowerCase();
  const current = readForgottenEntries(homeDir);
  if (!targetKey && !lower) {
    return { removedCount: 0, remainingCount: current.entries.length, entries: current.entries };
  }
  const kept = current.entries.filter((entry) => {
    if (targetKey && entry.key === targetKey) return false;
    if (lower && entry.body.trim().toLowerCase() === lower) return false;
    return true;
  });
  const removedCount = current.entries.length - kept.length;
  if (removedCount > 0) {
    fs.mkdirSync(path.dirname(current.path), { recursive: true });
    writeAtomicFile(current.path, formatForgottenDocument(kept), { fsync: true });
  }
  return { removedCount, remainingCount: kept.length, entries: kept };
}

/** @param {string | null} fence @param {string} line */
function stepCodeFence(fence, line) {
  if (fence) {
    const close = FENCE_CLOSE_RE.exec(line);
    if (close && close[1][0] === fence[0] && close[1].length >= fence.length) return null;
    return fence;
  }
  const open = FENCE_OPEN_RE.exec(line);
  return open ? open[1] : null;
}

/**
 * Split markdown into lines while preserving each line's exact original EOL (`\r\n`, `\n`, or `''`).
 * @param {string} markdown
 * @returns {Array<{ text: string, eol: string }>}
 */
function splitLinesPreservingEol(markdown) {
  const src = String(markdown ?? '');
  if (!src) return [];
  /** @type {Array<{ text: string, eol: string }>} */
  const out = [];
  let start = 0;
  for (let i = 0; i < src.length; i += 1) {
    if (src[i] === '\n') {
      const eol = i > start && src[i - 1] === '\r' ? '\r\n' : '\n';
      out.push({ text: src.slice(start, i - (eol.length - 1)), eol });
      start = i + 1;
    }
  }
  if (start < src.length) out.push({ text: src.slice(start), eol: '' });
  return out;
}

/** @param {Array<{ text: string, eol: string }>} tokens */
function joinTokens(tokens) {
  return tokens.map((tok) => `${tok.text}${tok.eol}`).join('');
}

/**
 * Internal fence-aware parser that retains exact line endings for byte-locked integrity.
 * @param {string} markdown
 */
function parseByteLockedSections(markdown) {
  const tokens = splitLinesPreservingEol(markdown);
  /** @type {Array<{ text: string, eol: string }>} */
  const preambleTokens = [];
  /** @type {Array<{ heading: string, tokens: Array<{ text: string, eol: string }>, locked: boolean }>} */
  const sections = [];
  /** @type {string | null} */
  let fence = null;
  /** @type {{ heading: string, tokens: Array<{ text: string, eol: string }>, locked: boolean } | null} */
  let active = null;

  for (const tok of tokens) {
    const wasInFence = Boolean(fence);
    fence = stepCodeFence(fence, tok.text);
    const headingMatch = !wasInFence && !fence ? H2_HEADING_RE.exec(tok.text) : null;
    if (headingMatch) {
      active = {
        heading: headingMatch[1].trim(),
        tokens: [tok],
        locked: BYTE_LOCKED_HEADING_RE.test(headingMatch[1].trim()),
      };
      sections.push(active);
      continue;
    }
    if (active) active.tokens.push(tok);
    else preambleTokens.push(tok);
  }

  return { preambleTokens, sections };
}

/**
 * Split markdown into fence-aware H2 sections and identify byte-locked sections.
 * Preserves original CRLF/LF line endings in each section's `raw` field.
 * @param {string} markdown
 */
export function extractByteLockedSections(markdown) {
  const { preambleTokens, sections } = parseByteLockedSections(markdown);
  const mapped = sections.map((sec) => ({
    heading: sec.heading,
    raw: joinTokens(sec.tokens).replace(/(?:\r?\n)+$/u, ''),
    locked: sec.locked,
  }));
  return {
    preamble: joinTokens(preambleTokens),
    sections: mapped,
    lockedBlocks: mapped.filter((sec) => sec.locked),
  };
}

/**
 * Verify every byte-locked section from `beforeMarkdown` remains verbatim (including EOLs) in `afterMarkdown`.
 * @param {string} beforeMarkdown
 * @param {string} afterMarkdown
 */
export function verifyByteLockedIntegrity(beforeMarkdown, afterMarkdown) {
  const before = extractByteLockedSections(beforeMarkdown);
  const after = String(afterMarkdown ?? '');
  /** @type {string[]} */
  const missingHeadings = [];
  for (const block of before.lockedBlocks) {
    if (!after.includes(block.raw)) missingHeadings.push(block.heading);
  }
  return { ok: missingHeadings.length === 0, missingHeadings };
}

/** @param {Array<{ sectionIdx: number, lineIdx: number, date: string, key: string }>} candidates */
function sortOldestFirst(candidates) {
  return candidates.sort((a, b) => {
    if (a.date !== b.date) return a.date.localeCompare(b.date);
    if (a.sectionIdx !== b.sectionIdx) return a.sectionIdx - b.sectionIdx;
    return a.lineIdx - b.lineIdx;
  });
}

/** @param {{ preambleTokens: Array<{ text: string, eol: string }>, sections: Array<{ heading: string, tokens: Array<{ text: string, eol: string }>, locked: boolean }> }} parsed */
function collectDroppableFacts(parsed) {
  /** @type {Array<{ sectionIdx: number, lineIdx: number, date: string, key: string }>} */
  const droppable = [];
  const blocks = [{ tokens: parsed.preambleTokens, locked: false, idx: -1 }];
  parsed.sections.forEach((sec, idx) => {
    blocks.push({ tokens: sec.tokens, locked: sec.locked, idx });
  });
  for (const block of blocks) {
    if (block.locked) continue;
    const facts = collectFactEntries(block.tokens.map((tok) => tok.text));
    for (const fact of facts) {
      droppable.push({
        sectionIdx: block.idx,
        lineIdx: fact.index,
        date: fact.date || '0000-00-00',
        key: normalizeForgottenKey(fact.body),
      });
    }
  }
  return { blocks, droppable };
}

/** @param {Array<{ tokens: Array<{ text: string, eol: string }>, locked: boolean, idx: number }>} blocks @param {Map<number, Set<number>>} dropped */
function renderSlimmedMarkdown(blocks, dropped) {
  /** @type {string[]} */
  const parts = [];
  for (const block of blocks) {
    if (block.locked) {
      parts.push(joinTokens(block.tokens));
      continue;
    }
    const skipSet = dropped.get(block.idx);
    const kept = skipSet ? block.tokens.filter((_, i) => !skipSet.has(i)) : block.tokens;
    const text = joinTokens(kept).replace(/(?:\r?\n){3,}/gu, '\n\n');
    if (text || block.idx >= 0) parts.push(text);
  }
  const joined = parts.join('');
  return joined ? (joined.endsWith('\n') ? joined : `${joined}\n`) : '';
}

/** @param {Map<number, Set<number>>} dropped @param {number} sectionIdx @param {number} lineIdx */
function markLineDropped(dropped, sectionIdx, lineIdx) {
  let set = dropped.get(sectionIdx);
  if (!set) {
    set = new Set();
    dropped.set(sectionIdx, set);
  }
  set.add(lineIdx);
}

/** @param {string} homeDir @param {string} raw @param {number} at */
function appendNotesArchive(homeDir, raw, at) {
  const archivePath = path.join(homeDir, NOTES_ARCHIVE_REL_PATH);
  fs.mkdirSync(path.dirname(archivePath), { recursive: true });
  const prev = fs.existsSync(archivePath) ? fs.readFileSync(archivePath, 'utf8') : '# NOTES Archive\n';
  const stamped = `${prev.replace(/\s*$/u, '')}\n\n## Archive ${new Date(at).toISOString()}\n\n${raw.replace(/\s*$/u, '')}\n`;
  writeAtomicFile(archivePath, stamped, { fsync: true });
  return archivePath;
}

/** @param {string} raw @param {number} targetChars */
function buildSlimmedNotes(raw, targetChars) {
  const rawParsed = parseByteLockedSections(raw);
  const parsed = {
    lockedBlocks: rawParsed.sections.filter((sec) => sec.locked),
  };
  const { blocks, droppable } = collectDroppableFacts(rawParsed);
  /** @type {Map<number, Set<number>>} */
  const dropped = new Map();
  let archivedCount = 0;

  // Phase A: deduplicate repeated non-locked facts, keeping the newest occurrence.
  /** @type {Map<string, { sectionIdx: number, lineIdx: number }>} */
  const latestByKey = new Map();
  for (const item of droppable) {
    if (!item.key) continue;
    const prev = latestByKey.get(item.key);
    if (prev) {
      markLineDropped(dropped, prev.sectionIdx, prev.lineIdx);
      archivedCount += 1;
    }
    latestByKey.set(item.key, item);
  }

  let candidate = renderSlimmedMarkdown(blocks, dropped);
  if (candidate.length > targetChars) {
    const remaining = sortOldestFirst(droppable.filter((it) => !dropped.get(it.sectionIdx)?.has(it.lineIdx)));
    for (const item of remaining) {
      markLineDropped(dropped, item.sectionIdx, item.lineIdx);
      archivedCount += 1;
      candidate = renderSlimmedMarkdown(blocks, dropped);
      if (candidate.length <= targetChars) break;
    }
  }
  return { parsed, candidate, archivedCount };
}

/**
 * Archive full `NOTES.md` and prune oldest non-locked facts when over `softLimitChars`.
 * Guarantees every byte-locked section survives verbatim and never writes to `forgotten.md`.
 * @param {{
 *   botId?: string | null,
 *   homeDir: string,
 *   softLimitChars?: number,
 *   at?: number,
 *   writeNotesFn: (args: { botId?: string | null, homeDir: string, content: string, at: number, recordForgotten: boolean, _lockHeld?: boolean }) => any,
 * }} params
 */
export function slimNotesIfNeeded({ botId = null, homeDir, softLimitChars = NOTES_SOFT_LIMIT_CHARS, at = Date.now(), writeNotesFn }) {
  assertNotWhaleV1Path(homeDir);
  const limit = Number.isFinite(softLimitChars) && softLimitChars > 0 ? Math.floor(softLimitChars) : NOTES_SOFT_LIMIT_CHARS;
  const initialRaw = readNotesRaw(homeDir);
  const initialLocked = extractByteLockedSections(initialRaw).lockedBlocks.map((b) => b.heading);
  if (initialRaw.length <= limit) {
    return {
      slimmed: false,
      reason: 'within_limit',
      beforeChars: initialRaw.length,
      afterChars: initialRaw.length,
      archivedCount: 0,
      lockedSections: initialLocked,
    };
  }
  return withNotesLock(homeDir, () => {
    const raw = readNotesRaw(homeDir);
    if (raw.length <= limit) {
      return {
        slimmed: false,
        reason: 'within_limit',
        beforeChars: raw.length,
        afterChars: raw.length,
        archivedCount: 0,
        lockedSections: extractByteLockedSections(raw).lockedBlocks.map((b) => b.heading),
      };
    }
    const targetChars = Math.max(1, Math.floor(limit * 0.85));
    const { parsed, candidate, archivedCount } = buildSlimmedNotes(raw, targetChars);
    const lockedSections = parsed.lockedBlocks.map((b) => b.heading);
    const integrity = verifyByteLockedIntegrity(raw, candidate);
    if (!integrity.ok) {
      return {
        slimmed: false,
        reason: 'byte_lock_violation',
        beforeChars: raw.length,
        afterChars: raw.length,
        archivedCount: 0,
        lockedSections,
        missingHeadings: integrity.missingHeadings,
      };
    }
    if (archivedCount === 0 || candidate.length >= raw.length) {
      return {
        slimmed: false,
        reason: 'no_droppable_facts',
        beforeChars: raw.length,
        afterChars: raw.length,
        archivedCount: 0,
        lockedSections,
      };
    }
    appendNotesArchive(homeDir, raw, at);
    writeNotesFn({ botId, homeDir, content: candidate, at, recordForgotten: false, _lockHeld: true });
    return {
      slimmed: true,
      beforeChars: raw.length,
      afterChars: candidate.length,
      archivedCount,
      archivePath: NOTES_ARCHIVE_REL_PATH,
      lockedSections,
    };
  });
}

/**
 * Periodic sweep entrypoint that checks all bots' `NOTES.md` against the soft limit.
 * @param {any} runtime
 * @param {{ botsStore: any, dshHome: string, now: number }} deps
 */
export function sweepBotsNotesHygiene(runtime, { botsStore, dshHome, now }) {
  if (!runtime?.memoryService?.slimNotes || !botsStore?.listBots || !dshHome) {
    return { checked: 0, slimmed: 0 };
  }
  const root = botsRootDir(dshHome);
  let checked = 0;
  let slimmed = 0;
  for (const bot of botsStore.listBots()) {
    if (!bot?.folder) continue;
    const homeDir = path.join(root, bot.folder);
    if (!fs.existsSync(path.join(homeDir, 'NOTES.md'))) continue;
    checked += 1;
    try {
      const res = runtime.memoryService.slimNotes({ botId: bot.id, homeDir, at: now });
      if (res?.slimmed) slimmed += 1;
    } catch { /* Best-effort hygiene sweep per bot. */ }
  }
  return { checked, slimmed };
}
