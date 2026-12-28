/**
 * Cohesive helper module for `whale-domain-codec.js`:
 * - Whitelisted/forbidden file path classification, recursive collection, and secret scanning
 * - Phase 1 pre-flight blocking checks (groups, workers, side chats/reviews, direct IM consumers)
 * - Deterministic `botStateDigest` calculation
 * - Work Item referential closure validation and trigger-safe SQLite restoration
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { scanBotText } from '../../src/shared/bot-package.js';
import { BOT_IM_CHANNELS } from '../../src/shared/bot-types.js';
import { botMetaDir, imRoutesPath, sha256Hex } from './fs-home.js';
import { scanPackageForSecrets } from './share-import-service.js';

export const WHALE_DOMAIN_SCHEMA_VERSION = 1;

export const WHALE_SWITCH_ERROR_CODES = Object.freeze({
  activeGroup: 'BOT_SWITCH_BLOCKED_ACTIVE_GROUP',
  activeWorker: 'BOT_SWITCH_BLOCKED_ACTIVE_WORKER',
  activeSideChat: 'BOT_SWITCH_BLOCKED_ACTIVE_SIDE_CHAT',
  unsupportedConsumer: 'BOT_SWITCH_BLOCKED_UNSUPPORTED_CONSUMER',
  plaintextSecret: 'BOT_SWITCH_BLOCKED_PLAINTEXT_SECRET',
  digestMismatch: 'BOT_DOMAIN_DIGEST_MISMATCH',
  closureBroken: 'BOT_WORK_ITEMS_CLOSURE_BROKEN',
  invalidFile: 'BOT_DOMAIN_FILE_INVALID',
  outboxNotDrained: 'BOT_JOURNAL_OUTBOX_NOT_DRAINED',
});

const MAX_SCAN_DEPTH = 10;
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const ALLOWED_ROOT_FILES = new Set(['SOUL.md', 'NOTES.md', 'CREW.md', 'plan.md', 'avatar.png']);
const ALLOWED_ROOT_DIRS = new Set(['skills', 'memory', 'reports', 'decisions']);
const SKIPPED_DIRS = new Set(['bot-credentials', '.whale', '.claude']);
const SKILL_ALLOWED_RE = /^skills\/[^/]+\/SKILL\.md$/u;
const MEMORY_ALLOWED_RE = /^memory\/[^/]+\.md$/u;
const MEMORY_JOURNAL_ALLOWED_RE = /^memory\/journal\/[^/]+\.md$/u;
const REPORTS_ALLOWED_RE = /^reports\/.+$/u;
const DECISIONS_ALLOWED_RE = /^decisions\/[^/]+\.tsv$/u;
const DIRECT_CONNECTOR_KEYS = new Set([...BOT_IM_CHANNELS, 'slack', 'linear', 'github']);
const ACTIVE_EXECUTION_STATES_SQL = "('queued','preparing','running','verifying','parked')";
const ACTIVE_REVIEW_PHASES_SQL = "('pending','verifying','approved','publishing')";

export class WhaleDomainCodecError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, any>} [data]
   */
  constructor(code, message, data = undefined) {
    super(message);
    this.name = 'WhaleDomainCodecError';
    this.code = code;
    if (data !== undefined) this.data = data;
  }
}

/**
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || value === undefined || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((/** @type {unknown} */ item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(obj).sort();
  return `{${keys.map((/** @type {string} */ k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/** @param {string} a @param {string} b */
export function sha256EqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/u.test(na) || !/^[0-9a-f]{64}$/u.test(nb)) return false;
  return crypto.timingSafeEqual(Buffer.from(na, 'hex'), Buffer.from(nb, 'hex'));
}

/** @param {unknown} raw */
function normalizeRelPosixPath(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.includes('\\') || trimmed.startsWith('/')) return '';
  if (/^[A-Za-z]:/u.test(trimmed)) return '';
  const parts = trimmed.split('/');
  if (parts.some((part) => !part || part === '.' || part === '..')) return '';
  return parts.join('/');
}

/** @param {unknown} relPath */
export function isForbiddenWhaleRelPath(relPath) {
  const norm = normalizeRelPosixPath(relPath);
  if (!norm) return true;
  const segments = norm.toLowerCase().split('/');
  const base = segments[segments.length - 1] ?? '';
  if (base.endsWith('.db') || base.endsWith('.db-wal') || base.endsWith('.db-shm')) return true;
  if (base === 'bot.json' || base === 'agents.md' || base === 'claude.md' || base === 'memory_fts') return true;
  return segments.some((seg) => SKIPPED_DIRS.has(seg));
}

/** @param {unknown} relPath */
export function isAllowedWhaleHomeRelPath(relPath) {
  const norm = normalizeRelPosixPath(relPath);
  if (!norm || isForbiddenWhaleRelPath(norm)) return false;
  return (
    ALLOWED_ROOT_FILES.has(norm)
    || SKILL_ALLOWED_RE.test(norm)
    || MEMORY_ALLOWED_RE.test(norm)
    || MEMORY_JOURNAL_ALLOWED_RE.test(norm)
    || REPORTS_ALLOWED_RE.test(norm)
    || DECISIONS_ALLOWED_RE.test(norm)
  );
}

/** @param {string} relPath */
export function isTextScanCandidate(relPath) {
  return relPath !== 'avatar.png' && !relPath.toLowerCase().endsWith('.png');
}

/** @param {string} relPrefix @param {string} name */
function shouldDescendBotDir(relPrefix, name) {
  const lower = name.toLowerCase();
  if (SKIPPED_DIRS.has(lower)) return false;
  return relPrefix !== '' || ALLOWED_ROOT_DIRS.has(lower);
}

/** @param {string} fullPath @param {string} relPath @param {number} size */
function readAllowedFileRecord(fullPath, relPath, size) {
  if (size > MAX_FILE_BYTES) {
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.invalidFile,
      `File ${relPath} exceeds max allowed transfer size (${MAX_FILE_BYTES} bytes)`,
      { relPath, bytes: size },
    );
  }
  const buf = fs.readFileSync(fullPath);
  return {
    entry: { relPath, sha256: sha256Hex(buf), bytes: buf.byteLength, contentBase64: buf.toString('base64') },
    text: isTextScanCandidate(relPath) ? buf.toString('utf8') : null,
  };
}

/** @param {string} botHome */
export function collectAllowedBotHomeFiles(botHome) {
  /** @type {Array<{ relPath: string, sha256: string, bytes: number, contentBase64: string }>} */
  const files = [];
  /** @type {Record<string, string>} */
  const textFiles = {};

  /** @param {string} currentDir @param {string} relPrefix @param {number} depth */
  function walk(currentDir, relPrefix, depth) {
    if (depth > MAX_SCAN_DEPTH || !fs.existsSync(currentDir)) return;
    const dirStat = fs.lstatSync(currentDir, { throwIfNoEntry: false });
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return;
    for (const name of fs.readdirSync(currentDir).sort((a, b) => a.localeCompare(b))) {
      const relPath = relPrefix ? `${relPrefix}/${name}` : name;
      const fullPath = path.join(currentDir, name);
      const stat = fs.lstatSync(fullPath, { throwIfNoEntry: false });
      if (!stat || stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (shouldDescendBotDir(relPrefix, name)) walk(fullPath, relPath, depth + 1);
      } else if (stat.isFile() && isAllowedWhaleHomeRelPath(relPath)) {
        const read = readAllowedFileRecord(fullPath, relPath, stat.size);
        files.push(read.entry);
        if (read.text !== null) textFiles[relPath] = read.text;
      }
    }
  }

  walk(botHome, '', 0);
  files.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return { files, textFiles };
}

/** @param {Record<string, string>} textFiles @param {string} botId */
export function assertNoPlaintextSecretsInFiles(textFiles, botId) {
  const findings = scanPackageForSecrets(textFiles).map((hit) => ({
    source: String(hit.source),
    rule: String(hit.rule),
  }));
  for (const [relPath, text] of Object.entries(textFiles)) {
    const scan = scanBotText(text, { file: relPath });
    for (const block of scan.blocks ?? []) {
      if (block.kind === 'secret') {
        findings.push({ source: relPath, rule: `scanBotText:${block.kind}:line:${block.line}` });
      }
    }
  }
  if (findings.length > 0) {
    const sources = [...new Set(findings.map((f) => f.source))];
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.plaintextSecret,
      `Bot ${botId} cannot be sealed: plaintext secret detected in ${sources.join(', ')}`,
      { botId, sources, findingsCount: findings.length },
    );
  }
}

/** @param {any} db @param {string} tableName */
export function tableExists(db, tableName) {
  const row = db.prepare("SELECT 1 AS ok FROM sqlite_schema WHERE type = 'table' AND name = ?").get(tableName);
  return Boolean(row?.ok);
}

/** @param {any} val */
function hasEnabledEntry(val) {
  if (val === true) return true;
  if (Array.isArray(val)) return val.some((x) => x && x.enabled !== false);
  return Boolean(val && typeof val === 'object' && val.enabled !== false && Object.keys(val).length > 0);
}

/** @param {any} bot */
function collectLegacyBotConsumers(bot) {
  /** @type {string[]} */
  const out = [];
  for (const key of ['slack', 'linear', 'github']) {
    if (bot?.[key] && typeof bot[key] === 'object' && bot[key].enabled !== false) out.push(key);
  }
  for (const key of ['slackApps', 'linearWorkspaces']) {
    if (Array.isArray(bot?.[key]) && bot[key].some((/** @type {any} */ entry) => entry && entry.enabled !== false)) {
      out.push(key);
    }
  }
  return out;
}

/** @param {Record<string, any>} connectors */
function collectBotConnectorsMapConsumers(connectors) {
  /** @type {string[]} */
  const out = [];
  for (const [key, val] of Object.entries(connectors)) {
    if (!val) continue;
    if (key === 'imChannels' && Array.isArray(val)) {
      for (const ch of val) {
        if (ch && typeof ch === 'object' && ch.enabled !== false && ch.active !== false) {
          out.push(`imChannel:${String(ch.channel ?? ch.id ?? 'unknown')}`);
        }
      }
      continue;
    }
    if (key === 'webhooks' && Array.isArray(val)) {
      if (val.some((/** @type {any} */ w) => w && w.enabled !== false)) out.push('webhooks');
      continue;
    }
    const lower = key.toLowerCase();
    if (DIRECT_CONNECTOR_KEYS.has(lower) && hasEnabledEntry(val)) out.push(lower);
    else if (typeof val === 'object' && !Array.isArray(val) && val.enabled === true) out.push(key);
  }
  return out;
}

/** A legacy route may omit targetKind. Group membership is checked separately.
 * @param {any} entry
 * @returns {string | null}
 */
function activeRouteBotId(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new Error('Invalid route');
  if (entry.enabled === false) return null;
  const group = entry.targetKind === 'group' || (!entry.botId && entry.groupId);
  const id = group ? entry.groupId : entry.botId;
  if (typeof id !== 'string' || !id.trim()) throw new Error('Missing route target');
  return group ? null : id.trim();
}

/** @param {string} botId @param {string} dshHome */
function collectImRouteConsumers(botId, dshHome) {
  /** @type {string[]} */
  const out = [];
  try {
    // The settings reader tolerates broken files for display. Migration
    // requires positive evidence that no live consumer will be abandoned.
    const file = imRoutesPath(botMetaDir(dshHome));
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat) return out;
    if (!stat.isFile()) throw new Error('Invalid route file');
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    const routes = doc?.routes;
    if ((doc?.version != null && ![1, 2].includes(doc.version)) ||
        !routes || typeof routes !== 'object' || Array.isArray(routes)) throw new Error('Invalid route document');
    for (const [routeKey, entry] of Object.entries(routes)) {
      if (activeRouteBotId(entry) === botId) out.push(`imRoute:${routeKey}`);
    }
  } catch {
    throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.unsupportedConsumer,
      'Cannot verify the active message routes for this teammate', { botId });
  }
  return out;
}

/** @param {any} bot @param {string} dshHome */
function detectActiveUnsupportedConsumers(bot, dshHome) {
  const connectors = bot?.connectors && typeof bot.connectors === 'object' && !Array.isArray(bot.connectors)
    ? collectBotConnectorsMapConsumers(bot.connectors)
    : [];
  return [...new Set([
    ...collectLegacyBotConsumers(bot),
    ...connectors,
    ...collectImRouteConsumers(String(bot?.id ?? ''), dshHome),
  ])];
}

/** @param {any} db @param {string} botId */
function assertNoActiveGroups(db, botId) {
  if (!tableExists(db, 'bot_groups')) return;
  /** @type {string[]} */
  const activeGroupIds = [];
  for (const row of db.prepare('SELECT id, record FROM bot_groups').all()) {
    let rec = null;
    try { rec = JSON.parse(String(row.record ?? '{}')); } catch { rec = null; }
    if (!rec || rec.archived === true || rec.deleted === true || rec.status === 'deleted') continue;
    if (Array.isArray(rec.botIds) && rec.botIds.includes(botId)) activeGroupIds.push(String(row.id));
  }
  if (activeGroupIds.length > 0) {
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.activeGroup,
      `Bot ${botId} participates in active group(s) (${activeGroupIds.join(', ')}) and cannot switch in Phase 1`,
      { botId, groupIds: activeGroupIds },
    );
  }
}

/** @param {any} db @param {string} botId */
function assertNoActiveWorkers(db, botId) {
  const openWork = tableExists(db, 'bot_work')
    ? db.prepare('SELECT id FROM bot_work WHERE bot_id = ? AND closed_at IS NULL').all(botId)
    : [];
  const activeExecs = tableExists(db, 'bot_executions')
    ? db.prepare(`SELECT execution_id FROM bot_executions WHERE bot_id = ? AND state IN ${ACTIVE_EXECUTION_STATES_SQL}`).all(botId)
    : [];
  if (openWork.length > 0 || activeExecs.length > 0) {
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.activeWorker,
      `Bot ${botId} has active coding worker(s) and cannot switch while work is in progress`,
      {
        botId,
        workIds: openWork.map((/** @type {any} */ r) => String(r.id)),
        executionIds: activeExecs.map((/** @type {any} */ r) => String(r.execution_id)),
      },
    );
  }
}

/** @param {any} db @param {string} botId @param {{ includeClosedAndActiveSideChats?: boolean }} [options] */
function assertNoActiveSideChatsOrReviews(db, botId, options = {}) {
  const allowSideChats = options?.includeClosedAndActiveSideChats === true;
  const chatSql = allowSideChats
    ? "SELECT session_id FROM bot_chats WHERE bot_id = ? AND closed_at IS NULL AND kind NOT IN ('home', 'side')"
    : "SELECT session_id FROM bot_chats WHERE bot_id = ? AND closed_at IS NULL AND kind != 'home'";
  const openSideChats = tableExists(db, 'bot_chats') ? db.prepare(chatSql).all(botId) : [];
  const activeReviews = tableExists(db, 'bot_item_reviews') && tableExists(db, 'bot_items')
    ? db.prepare(`
        SELECT r.review_uid FROM bot_item_reviews r
        JOIN bot_items i ON i.uid = r.item_uid
        WHERE i.owner_bot_id = ? AND r.phase IN ${ACTIVE_REVIEW_PHASES_SQL}
      `).all(botId)
    : [];
  if (openSideChats.length > 0 || activeReviews.length > 0) {
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.activeSideChat,
      `Bot ${botId} has open side chat(s) or active review publishing that must settle before switching in Phase 1`,
      {
        botId,
        sideChatSessionIds: openSideChats.map((/** @type {any} */ r) => String(r.session_id)),
        activeReviewUids: activeReviews.map((/** @type {any} */ r) => String(r.review_uid)),
      },
    );
  }
}

/** @param {any} db @param {any} bot @param {string} dshHome @param {{ includeClosedAndActiveSideChats?: boolean }} [options] */
export function assertPhase1SwitchPreconditions(db, bot, dshHome, options = {}) {
  const botId = String(bot.id);
  assertNoActiveGroups(db, botId);
  assertNoActiveWorkers(db, botId);
  assertNoActiveSideChatsOrReviews(db, botId, options);
  const consumers = detectActiveUnsupportedConsumers(bot, dshHome);
  if (consumers.length > 0) {
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.unsupportedConsumer,
      `Bot ${botId} has active direct IM/connector consumer(s) (${consumers.join(', ')}) unsupported in Phase 1`,
      { botId, consumers },
    );
  }
}

/** @param {any[]} workItems @param {string} botId */
function indexWorkItemsForClosure(workItems, botId) {
  const byUid = new Map();
  for (const item of workItems) {
    const uid = String(item?.uid ?? '').trim();
    if (!uid || byUid.has(uid)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, `Invalid or duplicate work item uid: ${uid}`);
    }
    if (String(item.owner_bot_id ?? '') !== String(botId)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, `Work item ${uid} does not belong to bot ${botId}`);
    }
    byUid.set(uid, item);
  }
  for (const item of workItems) {
    if (!item.parent_uid) continue;
    const parent = byUid.get(String(item.parent_uid));
    if (!parent || parent.node_kind !== 'group' || parent.parent_uid) {
      throw new WhaleDomainCodecError(
        WHALE_SWITCH_ERROR_CODES.closureBroken,
        `Work item ${item.uid} references missing or invalid parent_uid ${item.parent_uid}`,
      );
    }
  }
  return byUid;
}

/** @param {Map<string, any>} byUid @param {any[]} rows @param {string} label */
function assertRowsReferenceItems(byUid, rows, label) {
  for (const row of rows) {
    if (!byUid.has(String(row?.item_uid ?? ''))) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, `Work item ${label} references missing item_uid ${String(row?.item_uid ?? '')}`);
    }
  }
}

/** @param {Map<string, any>} byUid @param {any[]} workItems @param {any[]} itemReviews */
function assertReviewsClosure(byUid, workItems, itemReviews) {
  const reviewsByUid = new Map();
  for (const rev of itemReviews) {
    if (!byUid.has(String(rev?.item_uid ?? ''))) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, `Work item review ${String(rev?.review_uid ?? '')} references missing item_uid`);
    }
    reviewsByUid.set(String(rev.review_uid), rev);
  }
  for (const item of workItems) {
    if (!item.accepted_review_uid) continue;
    const rev = reviewsByUid.get(String(item.accepted_review_uid));
    if (!rev || String(rev.item_uid) !== String(item.uid)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, `Work item ${item.uid} references missing accepted_review_uid ${item.accepted_review_uid}`);
    }
  }
}

/**
 * Strictly verify referential closure for a bot's sealed/hydrated Work Items bundle.
 * @param {{ botId: string, workItems: any[], itemEvents: any[], itemLinks: any[], itemDependencies?: any[], itemReviews?: any[] }} closure
 */
export function validateWorkItemClosure({ botId, workItems, itemEvents, itemLinks, itemDependencies = [], itemReviews = [] }) {
  if (!Array.isArray(workItems) || !Array.isArray(itemEvents) || !Array.isArray(itemLinks)) {
    throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, 'Work items, events, and links must be arrays');
  }
  const byUid = indexWorkItemsForClosure(workItems, String(botId));
  assertRowsReferenceItems(byUid, itemEvents, 'event');
  assertRowsReferenceItems(byUid, itemLinks, 'link');
  for (const dep of Array.isArray(itemDependencies) ? itemDependencies : []) {
    if (!byUid.has(String(dep?.item_uid ?? '')) || !byUid.has(String(dep?.prerequisite_uid ?? ''))) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, `Work item dependency is not closed within bot ${botId}`);
    }
  }
  assertReviewsClosure(byUid, workItems, Array.isArray(itemReviews) ? itemReviews : []);
}

/**
 * Compute deterministic SHA-256 `botStateDigest` for a `whaleDomain` payload.
 * @param {Record<string, any>} domain
 */
export function computeBotStateDigest(domain) {
  const fileManifest = (Array.isArray(domain.files) ? domain.files : []).map((f) => ({
    relPath: f.relPath,
    sha256: f.sha256,
    bytes: f.bytes,
  }));
  return sha256Hex(canonicalJson({
    schemaVersion: domain.schemaVersion,
    botId: domain.botId,
    folder: domain.folder,
    name: domain.name,
    homeLogicalChatId: domain.homeLogicalChatId,
    sourceEpoch: domain.sourceEpoch,
    botRecord: domain.botRecord,
    chats: domain.chats,
    workItems: domain.workItems,
    itemEvents: domain.itemEvents,
    itemLinks: domain.itemLinks,
    itemDependencies: domain.itemDependencies ?? [],
    itemReviews: domain.itemReviews ?? [],
    files: fileManifest,
  }));
}

/** @param {any} db @param {string} botId */
function clearBotWorkItemsInTx(db, botId) {
  const existingUids = db.prepare('SELECT uid FROM bot_items WHERE owner_bot_id = ?').all(botId).map((/** @type {any} */ r) => String(r.uid));
  if (existingUids.length === 0) return;
  const ph = existingUids.map(() => '?').join(', ');
  db.prepare(`DELETE FROM bot_item_dependencies WHERE item_uid IN (${ph}) OR prerequisite_uid IN (${ph})`).run(...existingUids, ...existingUids);
  db.prepare(`DELETE FROM bot_item_reviews WHERE item_uid IN (${ph})`).run(...existingUids);
  db.prepare(`DELETE FROM bot_item_links WHERE item_uid IN (${ph})`).run(...existingUids);
  db.prepare(`DELETE FROM bot_item_events WHERE item_uid IN (${ph})`).run(...existingUids);
  db.prepare('DELETE FROM bot_items WHERE owner_bot_id = ? AND parent_uid IS NOT NULL').run(botId);
  db.prepare('DELETE FROM bot_items WHERE owner_bot_id = ?').run(botId);
}

/** @param {any} row @param {string} key @param {any} [fallback] */
function fieldOr(row, key, fallback = null) {
  const val = row?.[key];
  return val === undefined ? fallback : val;
}

/** @param {any} item @param {string} botId @param {string} remappedChatId @param {number} now */
function buildItemInsertParams(item, botId, remappedChatId, now) {
  const isDone = item.status === 'done';
  return [
    item.uid, item.number, botId, remappedChatId, item.source, fieldOr(item, 'made_by'),
    item.title, fieldOr(item, 'description'), fieldOr(item, 'done_means'),
    isDone ? 'review' : String(item.status || 'planned'), fieldOr(item, 'question_event'), fieldOr(item, 'close_note'),
    fieldOr(item, 'version', 1), fieldOr(item, 'last_event_id', 0), fieldOr(item, 'last_activity_at', now),
    fieldOr(item, 'created_at', now), fieldOr(item, 'updated_at', now), isDone ? null : fieldOr(item, 'closed_at'),
    fieldOr(item, 'others_last_event_id', 0), fieldOr(item, 'snoozed_until'),
    fieldOr(item, 'wait_note'), fieldOr(item, 'wait_until'), fieldOr(item, 'wait_checked_at'),
    fieldOr(item, 'assignee_kind', 'bot'), fieldOr(item, 'node_kind', 'task'), fieldOr(item, 'parent_uid'),
    fieldOr(item, 'offered_session_id'), fieldOr(item, 'executor_ref'), fieldOr(item, 'execution_fence', 0),
    null, null, null, fieldOr(item, 'origin_node_id', ''), fieldOr(item, 'sync_meta'),
  ];
}

/** @param {any} rev @param {number} now */
function buildReviewInsertParams(rev, now) {
  return [
    rev.review_uid, rev.item_uid, rev.phase, fieldOr(rev, 'spec_digest'), fieldOr(rev, 'candidate_digest'),
    fieldOr(rev, 'profile_id'), fieldOr(rev, 'profile_digest'), fieldOr(rev, 'target_key'),
    fieldOr(rev, 'expected_oid'), fieldOr(rev, 'candidate_oid'), fieldOr(rev, 'run_generation', 1),
    fieldOr(rev, 'approver_principal'), fieldOr(rev, 'created_at', now), fieldOr(rev, 'updated_at', now),
  ];
}

/** @param {any} db @param {any[]} itemReviews @param {any[]} deferredDoneTasks @param {any[]} deferredDoneGroups @param {number} now */
function restoreReviewsAndMarkDoneInTx(db, itemReviews, deferredDoneTasks, deferredDoneGroups, now) {
  const insertReviewStmt = db.prepare(`
    INSERT INTO bot_item_reviews (
      review_uid, item_uid, phase, spec_digest, candidate_digest, profile_id, profile_digest,
      target_key, expected_oid, candidate_oid, run_generation, approver_principal, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const inserted = new Set();
  for (const rev of itemReviews) {
    insertReviewStmt.run(...buildReviewInsertParams(rev, now));
    inserted.add(String(rev.review_uid));
  }
  const markDoneStmt = db.prepare(
    "UPDATE bot_items SET status = 'done', accepted_review_uid = ?, closed_at = ?, updated_at = ? WHERE uid = ?",
  );
  for (const task of deferredDoneTasks) {
    let reviewUid = String(fieldOr(task, 'accepted_review_uid', '') || '');
    if (!reviewUid || !inserted.has(reviewUid)) {
      reviewUid = `hydr-rev-${task.uid}`;
      insertReviewStmt.run(reviewUid, task.uid, 'settled', null, null, null, null, null, null, null, 1, 'host:hydrate', fieldOr(task, 'closed_at', now), fieldOr(task, 'updated_at', now));
      inserted.add(reviewUid);
    }
    markDoneStmt.run(reviewUid, fieldOr(task, 'closed_at', now), fieldOr(task, 'updated_at', now), task.uid);
  }
  for (const grp of deferredDoneGroups) {
    markDoneStmt.run(fieldOr(grp, 'accepted_review_uid'), fieldOr(grp, 'closed_at', now), fieldOr(grp, 'updated_at', now), grp.uid);
  }
}

/** @param {any} db @param {any} domain @param {number} now */
function insertWorkItemChildrenInTx(db, domain, now) {
  const insertEvent = db.prepare(
    'INSERT INTO bot_item_events (id, item_uid, kind, actor, data, mail, action, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  );
  for (const ev of Array.isArray(domain.itemEvents) ? domain.itemEvents : []) {
    insertEvent.run(ev.id, ev.item_uid, ev.kind, ev.actor, ev.data, ev.mail ?? null, ev.action ?? 0, ev.created_at ?? now);
  }
  const insertLink = db.prepare(
    'INSERT INTO bot_item_links (item_uid, kind, ref, added_event, meta) VALUES (?, ?, ?, ?, ?)',
  );
  for (const link of Array.isArray(domain.itemLinks) ? domain.itemLinks : []) {
    insertLink.run(link.item_uid, link.kind, link.ref, link.added_event ?? 0, link.meta ?? null);
  }
  const insertDep = db.prepare(
    'INSERT INTO bot_item_dependencies (item_uid, prerequisite_uid, created_at) VALUES (?, ?, ?)',
  );
  for (const dep of Array.isArray(domain.itemDependencies) ? domain.itemDependencies : []) {
    insertDep.run(dep.item_uid, dep.prerequisite_uid, dep.created_at ?? now);
  }
}

// Task numbers and event rowids are host-global. Keep stable UIDs and
// allocate a fresh ordered range on a collision, including every reference.
// Called after clearing only this bot and within the hydration transaction.
/** @param {any} db @param {any} domain */
function allocateLocalNumbers(db, domain) {
  const events = Array.isArray(domain.itemEvents) ? domain.itemEvents : [];
  const items = Array.isArray(domain.workItems) ? domain.workItems : [];
  /** @param {number[]} ids @param {string} collision @param {string} maximum */
  function mapping(ids, collision, maximum) {
    const unique = new Set(ids);
    if (ids.length !== unique.size || ids.some((id) => !Number.isSafeInteger(id) || id < 1)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.closureBroken, 'Invalid work item identifiers');
    }
    const exists = db.prepare(collision);
    if (!ids.some((id) => exists.get(id))) return new Map();
    const start = Number(db.prepare(maximum).get().highest) + 1;
    return new Map(ids.sort((a, b) => a - b).map((old, index) => [old, start + index]));
  }
  const numbers = mapping(items.map((/** @type {any} */ item) => item.number),
    'SELECT 1 FROM bot_items WHERE number=?', 'SELECT coalesce(max(number),0) AS highest FROM bot_items');
  const ids = mapping(events.map((/** @type {any} */ event) => event.id),
    'SELECT 1 FROM bot_item_events WHERE id=?', 'SELECT coalesce(max(id),0) AS highest FROM bot_item_events');
  if (!numbers.size && !ids.size) return domain;
  /** @param {any} id */
  const event = (id) => ids.get(id) ?? id;
  return {
    ...domain,
    workItems: items.map((/** @type {any} */ row) => ({
      ...row, number: numbers.get(row.number) ?? row.number, question_event: event(row.question_event),
      last_event_id: event(row.last_event_id), others_last_event_id: event(row.others_last_event_id),
    })),
    itemEvents: events.map((/** @type {any} */ row) => ({ ...row, id: event(row.id) })),
    itemLinks: (domain.itemLinks ?? []).map((/** @type {any} */ row) => ({ ...row, added_event: event(row.added_event) })),
  };
}

/**
 * @param {any} db
 * @param {string} botId
 * @param {any} domain
 * @param {string} targetHomeSessionId
 * @param {number} now
 * @param {Map<string, string> | null} [chatSessionRemap]
 */
export function restoreWorkItemsClosureInTx(db, botId, domain, targetHomeSessionId, now, chatSessionRemap = null) {
  clearBotWorkItemsInTx(db, botId);
  domain = allocateLocalNumbers(db, domain);
  const workItems = Array.isArray(domain.workItems) ? domain.workItems : [];
  if (workItems.length === 0) return;

  const sourceHomeIds = new Set(
    (Array.isArray(domain.chats) ? domain.chats : [])
      .filter((/** @type {any} */ c) => c.kind === 'home')
      .flatMap((/** @type {any} */ c) => [c.sessionId, c.hostRawSessionId])
      .filter(Boolean),
  );
  if (domain.botRecord?.chatSessionId) sourceHomeIds.add(domain.botRecord.chatSessionId);

  const sortedItems = [...workItems].sort((a, b) => {
    const ga = a.node_kind === 'group' ? 0 : 1;
    const gb = b.node_kind === 'group' ? 0 : 1;
    return ga !== gb ? ga - gb : Number(a.number ?? 0) - Number(b.number ?? 0);
  });

  const insertItem = db.prepare(`
    INSERT INTO bot_items (
      uid, number, owner_bot_id, chat_id, source, made_by, title, description, done_means,
      status, question_event, close_note, version, last_event_id, last_activity_at,
      created_at, updated_at, closed_at, others_last_event_id, snoozed_until,
      wait_note, wait_until, wait_checked_at, assignee_kind,
      node_kind, parent_uid, offered_session_id, executor_ref, execution_fence,
      lease_until, lease_boot_epoch, accepted_review_uid, legacy_done, origin_node_id, sync_meta
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?
    )
  `);

  /** @type {any[]} */
  const deferredDoneTasks = [];
  /** @type {any[]} */
  const deferredDoneGroups = [];
  for (const item of sortedItems) {
    const rawChat = String(item.chat_id || targetHomeSessionId);
    const remappedChatId = chatSessionRemap?.get(rawChat)
      ?? (sourceHomeIds.has(rawChat) ? targetHomeSessionId : rawChat);
    insertItem.run(...buildItemInsertParams(item, botId, remappedChatId, now));
    if (item.status === 'done') {
      (item.node_kind === 'group' ? deferredDoneGroups : deferredDoneTasks).push(item);
    }
  }

  restoreReviewsAndMarkDoneInTx(db, Array.isArray(domain.itemReviews) ? domain.itemReviews : [], deferredDoneTasks, deferredDoneGroups, now);
  insertWorkItemChildrenInTx(db, domain, now);
}
