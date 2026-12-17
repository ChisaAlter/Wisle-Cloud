/**
 * Three-way Markdown reconciler for Whale `SOUL.md` and `NOTES.md`.
 *
 * Guarantees:
 * - Tracks explicit fact IDs, normalized fact keys, updates, and explicit deletions
 *   (deleted facts are NEVER resurrected).
 * - Preserves verbatim raw text from both sides on synonymous rewrites, contradictory
 *   facts, modify/delete races, and concurrent edits to `## Never`.
 * - Keeps the current authoritative (`remoteText`) version as `officialText` whenever
 *   any unresolved conflict exists.
 */
import crypto from 'node:crypto';

const HEADING_RE = /^(#{1,6})\s+(.+?)\s*$/u;
const NEVER_HEADING_RE = /^#{1,6}\s+(?:never\b|永不|禁止|绝不)/iu;
const EXPLICIT_ID_HTML_RE = /<!--\s*(?:fact|id)\s*:\s*([A-Za-z0-9_.:-]+)\s*-->/iu;
const EXPLICIT_ID_BRACKET_RE = /\[(?:fact|id)\s*:\s*([A-Za-z0-9_.:-]+)\]/iu;
const BULLET_PREFIX_RE = /^\s*(?:[-*+]|\d+[.)])\s+/u;
const NEGATION_PREFIX_RE = /^(?:do\s+not|don't|never|avoid|forbid|no\s+longer|not|不要|禁止|绝不|避免|不)\s*/iu;
const AFFIRMATIVE_PREFIX_RE = /^(?:always|must|prefer|allow|总是|必须|优先|允许)\s*/iu;
const DISABLE_VERB_RE = /^(?:disable|禁用)\s*/iu;
const ENABLE_VERB_RE = /^(?:enable|启用)\s*/iu;

/** @param {string} text */
function normalizeNewlines(text) {
  return String(text ?? '').replace(/\r\n?/gu, '\n');
}

/** @param {string} line */
function extractExplicitFactId(line) {
  const htmlMatch = EXPLICIT_ID_HTML_RE.exec(line);
  if (htmlMatch?.[1]) return `id:${htmlMatch[1].trim().toLowerCase()}`;
  const bracketMatch = EXPLICIT_ID_BRACKET_RE.exec(line);
  if (bracketMatch?.[1]) return `id:${bracketMatch[1].trim().toLowerCase()}`;
  return '';
}

/** @param {string} raw */
function stripFactDecorators(raw) {
  return String(raw ?? '')
    .replace(BULLET_PREFIX_RE, '')
    .replace(EXPLICIT_ID_HTML_RE, '')
    .replace(EXPLICIT_ID_BRACKET_RE, '')
    .replace(/[*_`~]/gu, '')
    .replace(/\s+/gu, ' ')
    .trim();
}

/**
 * Normalize a Markdown fact line to a stable comparison key.
 * Preserves explicit `[fact:id]` / `<!-- id:... -->` identifiers when present,
 * extracts normalized subject key for `Key: Value` / `Key：Value` facts,
 * and otherwise returns the cleaned lowercase statement.
 *
 * @param {string} rawLine
 * @returns {string}
 */
export function normalizeFactKey(rawLine) {
  const explicitId = extractExplicitFactId(String(rawLine ?? ''));
  if (explicitId) return explicitId;
  const cleaned = stripFactDecorators(rawLine).replace(/[。.!！;；]+$/gu, '').trim();
  if (!cleaned) return '';
  const kvMatch = /^([^:：]{1,48})[:：]\s*(.+)$/u.exec(cleaned);
  if (kvMatch?.[1] && !/[。!?！？]/u.test(kvMatch[1])) {
    return kvMatch[1].trim().toLowerCase();
  }
  return cleaned.toLowerCase();
}

/** @param {string} rawLine */
function normalizeFactValue(rawLine) {
  const cleaned = stripFactDecorators(rawLine).replace(/[。.!！;；]+$/gu, '').trim().toLowerCase();
  const kvMatch = /^([^:：]{1,48})[:：]\s*(.+)$/u.exec(cleaned);
  if (kvMatch?.[2] && !/[。!?！？]/u.test(kvMatch[1])) {
    return kvMatch[2].trim().toLowerCase();
  }
  return cleaned;
}

/** @param {string} rawLine */
function extractPolarity(rawLine) {
  const cleaned = stripFactDecorators(rawLine).replace(/[。.!！;；]+$/gu, '').trim().toLowerCase();
  if (DISABLE_VERB_RE.test(cleaned)) {
    return { negative: true, stem: cleaned.replace(DISABLE_VERB_RE, '').trim() };
  }
  if (ENABLE_VERB_RE.test(cleaned)) {
    return { negative: false, stem: cleaned.replace(ENABLE_VERB_RE, '').trim() };
  }
  if (NEGATION_PREFIX_RE.test(cleaned)) {
    return { negative: true, stem: cleaned.replace(NEGATION_PREFIX_RE, '').trim() };
  }
  if (AFFIRMATIVE_PREFIX_RE.test(cleaned)) {
    return { negative: false, stem: cleaned.replace(AFFIRMATIVE_PREFIX_RE, '').trim() };
  }
  return { negative: false, stem: cleaned };
}

/** @param {string} text */
function tokenizeForSimilarity(text) {
  const cleaned = stripFactDecorators(text).toLowerCase();
  /** @type {Set<string>} */
  const tokens = new Set();
  for (const word of cleaned.split(/[^a-z0-9\u4e00-\u9fff]+/u)) {
    if (!word) continue;
    if (/^[\u4e00-\u9fff]+$/u.test(word) && word.length > 2) {
      for (let i = 0; i < word.length - 1; i += 1) tokens.add(word.slice(i, i + 2));
    } else if (word.length >= 2) {
      tokens.add(word);
    }
  }
  return tokens;
}

/** @param {string} a @param {string} b */
function tokenJaccard(a, b) {
  const setA = tokenizeForSimilarity(a);
  const setB = tokenizeForSimilarity(b);
  if (setA.size === 0 || setB.size === 0) return 0;
  let shared = 0;
  for (const tok of setA) {
    if (setB.has(tok)) shared += 1;
  }
  return shared / (setA.size + setB.size - shared);
}

/**
 * Split a Markdown document into ordered sections keyed by normalized heading.
 * @param {string} text
 */
function parseMarkdownSections(text) {
  const lines = normalizeNewlines(text).split('\n');
  /** @type {Array<{ id: string, headingLine: string, isNever: boolean, lines: string[] }>} */
  const sections = [];
  /** @type {{ id: string, headingLine: string, isNever: boolean, lines: string[] }} */
  let current = { id: '__preamble__', headingLine: '', isNever: false, lines: [] };
  sections.push(current);

  for (const line of lines) {
    const match = HEADING_RE.exec(line.trim());
    if (match) {
      const headingLine = line.trim();
      const id = `${match[1]} ${match[2].trim().toLowerCase()}`;
      current = {
        id,
        headingLine,
        isNever: NEVER_HEADING_RE.test(headingLine),
        lines: [],
      };
      sections.push(current);
    } else {
      current.lines.push(line);
    }
  }
  return sections;
}

/** @param {string[]} lines */
function parseSectionFacts(lines) {
  /** @type {Array<{ key: string, raw: string, normalizedValue: string }>} */
  const facts = [];
  /** @type {Map<string, number>} */
  const seenKeys = new Map();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const baseKey = normalizeFactKey(trimmed);
    const count = seenKeys.get(baseKey) ?? 0;
    seenKeys.set(baseKey, count + 1);
    const key = count === 0 ? baseKey : `${baseKey}#${count}`;
    facts.push({ key, raw: line, normalizedValue: normalizeFactValue(trimmed) });
  }
  return facts;
}

/** @param {string[]} lines */
function trimSectionBody(lines) {
  return lines.join('\n').trim();
}

/**
 * @param {string} fileName
 * @param {string} section
 * @param {string} kind
 * @param {string | null} baseRaw
 * @param {string | null} localRaw
 * @param {string | null} remoteRaw
 * @param {string} reason
 */
function buildMarkdownConflict(fileName, section, kind, baseRaw, localRaw, remoteRaw, reason) {
  return {
    conflictId: `md_${crypto.randomUUID().slice(0, 12)}`,
    dataType: 'soul_notes_three_way',
    fileName,
    section,
    kind,
    reason,
    baseRaw,
    localRaw,
    remoteRaw,
    authoritativeKept: true,
    requiresManualResolution: true,
  };
}

/**
 * @param {any} a
 * @param {any} b
 */
function detectAddedPairConflict(a, b) {
  const polA = extractPolarity(a.raw);
  const polB = extractPolarity(b.raw);
  if (polA.stem && polA.stem === polB.stem && polA.negative !== polB.negative) {
    return { kind: 'contradictory_fact', reason: 'Opposite polarity facts added on local and remote' };
  }
  const sim = tokenJaccard(a.raw, b.raw);
  if (sim >= 0.55 && a.normalizedValue !== b.normalizedValue) {
    return { kind: 'synonymous_rewrite', reason: 'Potentially synonymous or conflicting rewrites added on both sides' };
  }
  return null;
}

/**
 * Reconcile one fact present in the common base against local and remote.
 * @param {string} fileName
 * @param {string} sectionLabel
 * @param {{ key: string, raw: string, normalizedValue: string }} baseFact
 * @param {{ key: string, raw: string, normalizedValue: string } | undefined} localFact
 * @param {{ key: string, raw: string, normalizedValue: string } | undefined} remoteFact
 */
function reconcileBaseFactEntry(fileName, sectionLabel, baseFact, localFact, remoteFact) {
  const localSame = Boolean(localFact && localFact.raw.trim() === baseFact.raw.trim());
  const remoteSame = Boolean(remoteFact && remoteFact.raw.trim() === baseFact.raw.trim());
  if (!localFact && !remoteFact) return { deleted: true, line: null, conflict: null };
  if (!localFact && remoteSame) return { deleted: true, line: null, conflict: null };
  if (!remoteFact && localSame) return { deleted: true, line: null, conflict: null };
  if (!localFact && remoteFact) {
    return {
      deleted: false,
      line: remoteFact.raw,
      conflict: buildMarkdownConflict(
        fileName, sectionLabel, 'delete_modify_conflict',
        baseFact.raw, null, remoteFact.raw,
        'Fact deleted locally while modified on authoritative host',
      ),
    };
  }
  if (!remoteFact && localFact) {
    return {
      deleted: false,
      line: null,
      conflict: buildMarkdownConflict(
        fileName, sectionLabel, 'modify_delete_conflict',
        baseFact.raw, localFact.raw, null,
        'Fact modified locally while deleted on authoritative host',
      ),
    };
  }
  if (!localFact || !remoteFact) return { deleted: false, line: null, conflict: null };
  if (localFact.raw.trim() === remoteFact.raw.trim() || localSame) {
    return { deleted: false, line: remoteFact.raw, conflict: null };
  }
  if (remoteSame) return { deleted: false, line: localFact.raw, conflict: null };
  return {
    deleted: false,
    line: remoteFact.raw,
    conflict: buildMarkdownConflict(
      fileName, sectionLabel, 'contradictory_fact',
      baseFact.raw, localFact.raw, remoteFact.raw,
      'Same fact updated differently on local and authoritative host',
    ),
  };
}

/**
 * Reconcile facts newly added on local and/or remote (absent from base).
 * @param {string} fileName
 * @param {string} sectionLabel
 * @param {Array<{ key: string, raw: string, normalizedValue: string }>} localAdded
 * @param {Array<{ key: string, raw: string, normalizedValue: string }>} remoteAdded
 */
function reconcileAddedFacts(fileName, sectionLabel, localAdded, remoteAdded) {
  /** @type {string[]} */
  const lines = [];
  /** @type {Array<Record<string, any>>} */
  const conflicts = [];
  /** @type {Set<string>} */
  const handledLocalKeys = new Set();

  for (const rFact of remoteAdded) {
    const exactLocal = localAdded.find((l) => l.key === rFact.key);
    if (exactLocal) {
      handledLocalKeys.add(exactLocal.key);
      if (exactLocal.raw.trim() !== rFact.raw.trim()) {
        conflicts.push(buildMarkdownConflict(
          fileName, sectionLabel, 'contradictory_fact',
          null, exactLocal.raw, rFact.raw,
          'Same fact key added with conflicting values on both sides',
        ));
      }
      lines.push(rFact.raw);
      continue;
    }
    const pairMatch = localAdded.find((l) => !handledLocalKeys.has(l.key) && detectAddedPairConflict(l, rFact));
    if (pairMatch) {
      handledLocalKeys.add(pairMatch.key);
      const verdict = detectAddedPairConflict(pairMatch, rFact);
      conflicts.push(buildMarkdownConflict(
        fileName, sectionLabel, verdict?.kind || 'contradictory_fact',
        null, pairMatch.raw, rFact.raw,
        verdict?.reason || 'Conflicting additions on local and remote',
      ));
    }
    lines.push(rFact.raw);
  }
  for (const lFact of localAdded) {
    if (!handledLocalKeys.has(lFact.key)) lines.push(lFact.raw);
  }
  return { lines, conflicts };
}

/**
 * @param {string} fileName
 * @param {string} sectionLabel
 * @param {Array<{ key: string, raw: string, normalizedValue: string }>} baseFacts
 * @param {Array<{ key: string, raw: string, normalizedValue: string }>} localFacts
 * @param {Array<{ key: string, raw: string, normalizedValue: string }>} remoteFacts
 */
function mergeSectionFacts(fileName, sectionLabel, baseFacts, localFacts, remoteFacts) {
  const baseMap = new Map(baseFacts.map((f) => [f.key, f]));
  const localMap = new Map(localFacts.map((f) => [f.key, f]));
  const remoteMap = new Map(remoteFacts.map((f) => [f.key, f]));
  /** @type {string[]} */
  const mergedLines = [];
  /** @type {string[]} */
  const deletedKeys = [];
  /** @type {Array<Record<string, any>>} */
  const conflicts = [];

  for (const baseFact of baseFacts) {
    const step = reconcileBaseFactEntry(
      fileName, sectionLabel, baseFact, localMap.get(baseFact.key), remoteMap.get(baseFact.key),
    );
    if (step.deleted) deletedKeys.push(baseFact.key);
    if (step.conflict) conflicts.push(step.conflict);
    if (step.line !== null) mergedLines.push(step.line);
  }

  const added = reconcileAddedFacts(
    fileName,
    sectionLabel,
    localFacts.filter((f) => !baseMap.has(f.key)),
    remoteFacts.filter((f) => !baseMap.has(f.key)),
  );
  mergedLines.push(...added.lines);
  conflicts.push(...added.conflicts);
  return { mergedLines, deletedKeys, conflicts };
}

/**
 * @param {Array<Array<{ id: string }>>} sectionLists
 * @returns {string[]}
 */
function collectOrderedSectionIds(sectionLists) {
  /** @type {string[]} */
  const orderedIds = [];
  for (const list of sectionLists) {
    for (const sec of list) {
      if (!orderedIds.includes(sec.id)) orderedIds.push(sec.id);
    }
  }
  return orderedIds;
}

/** @param {any} bSec @param {any} lSec @param {any} rSec */
function extractSectionMeta(bSec, lSec, rSec) {
  const candidates = [rSec, lSec, bSec].filter(Boolean);
  const firstHeading = candidates.find((s) => s.headingLine)?.headingLine ?? '';
  const isNever = candidates.some((s) => s.isNever === true);
  return {
    headingLine: firstHeading,
    isNever,
    bLines: bSec ? bSec.lines : [],
    lLines: lSec ? lSec.lines : [],
    rLines: rSec ? rSec.lines : [],
  };
}

/**
 * @param {string} fileName
 * @param {any} bSec
 * @param {any} lSec
 * @param {any} rSec
 */
function reconcileSingleSection(fileName, bSec, lSec, rSec) {
  const { headingLine, isNever, bLines, lLines, rLines } = extractSectionMeta(bSec, lSec, rSec);
  const bBody = trimSectionBody(bLines);
  const lBody = trimSectionBody(lLines);
  const rBody = trimSectionBody(rLines);

  if (isNever && lBody !== bBody && rBody !== bBody && lBody !== rBody) {
    const conflict = buildMarkdownConflict(
      fileName, headingLine || '## Never', 'never_section_concurrent_edit',
      bBody, lBody, rBody,
      'Concurrent edits to ## Never section require manual resolution; keeping authoritative text',
    );
    return {
      block: [headingLine, rBody].filter(Boolean).join('\n'),
      deletedKeys: /** @type {string[]} */ ([]),
      conflicts: [conflict],
    };
  }

  const res = mergeSectionFacts(
    fileName,
    headingLine || '__preamble__',
    parseSectionFacts(bLines),
    parseSectionFacts(lLines),
    parseSectionFacts(rLines),
  );
  const block = (headingLine || res.mergedLines.length > 0)
    ? [headingLine, ...res.mergedLines].filter((line) => line !== '').join('\n')
    : '';
  return { block, deletedKeys: res.deletedKeys, conflicts: res.conflicts };
}

/**
 * Three-way reconcile for `SOUL.md` / `NOTES.md`.
 *
 * @param {{
 *   fileName?: string,
 *   baseText?: string,
 *   localText?: string,
 *   remoteText?: string,
 * }} input
 */
export function reconcileMarkdownThreeWay(input) {
  const src = input && typeof input === 'object' ? input : {};
  const fileName = String(src.fileName ?? 'NOTES.md').trim() || 'NOTES.md';
  const baseText = normalizeNewlines(src.baseText ?? '');
  const localText = normalizeNewlines(src.localText ?? '');
  const remoteText = normalizeNewlines(src.remoteText ?? '');

  const baseSections = parseMarkdownSections(baseText);
  const localSections = parseMarkdownSections(localText);
  const remoteSections = parseMarkdownSections(remoteText);
  const baseMap = new Map(baseSections.map((s) => [s.id, s]));
  const localMap = new Map(localSections.map((s) => [s.id, s]));
  const remoteMap = new Map(remoteSections.map((s) => [s.id, s]));

  const orderedIds = collectOrderedSectionIds([baseSections, remoteSections, localSections]);
  /** @type {string[]} */
  const renderedBlocks = [];
  /** @type {string[]} */
  const deletedFactKeys = [];
  /** @type {Array<Record<string, any>>} */
  const conflicts = [];

  for (const secId of orderedIds) {
    const out = reconcileSingleSection(fileName, baseMap.get(secId), localMap.get(secId), remoteMap.get(secId));
    if (out.block) renderedBlocks.push(out.block);
    deletedFactKeys.push(...out.deletedKeys);
    conflicts.push(...out.conflicts);
  }

  const proposedText = renderedBlocks.join('\n\n') + (renderedBlocks.length > 0 ? '\n' : '');
  const hasConflicts = conflicts.length > 0;
  return {
    dataType: 'soul_notes_three_way',
    fileName,
    status: hasConflicts ? 'conflict' : 'clean',
    hasConflicts,
    officialText: hasConflicts ? remoteText : proposedText,
    proposedText,
    authoritativePreserved: hasConflicts,
    deletedFactKeys,
    conflicts,
  };
}
