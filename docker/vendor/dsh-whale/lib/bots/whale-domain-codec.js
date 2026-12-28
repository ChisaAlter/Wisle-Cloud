/**
 * Narrow Whale Domain Codec (`WhaleDomainCodec`):
 * - `sealBotDomainState`: Phase 1 pre-flight blocking checks, journal outbox drain,
 *   plaintext secret scan, single read-consistent DB snapshot with strict Work Item
 *   referential closure, and whitelisted file tree capture.
 * - `hydrateBotDomainState`: digest & SHA-256 verification, strict path containment,
 *   work item closure validation, dedicated recovery write (`firstRun: false`, zero
 *   duplicate kickoff), source-host path stripping, target managed file re-projection
 *   (`bot.json`, `AGENTS.md`, `CLAUDE.md`), local `memory_fts` rebuild, and placement
 *   fence update.
 *
 * Strictly a narrow domain codec grafted onto the unified ExecutionSwitch engine —
 * never orchestrates switching or performs control-plane lease CAS.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  normalizeBotHostId,
  normalizeBotPlacement,
  normalizeBotRecord,
} from '../../src/shared/bot-types.js';
import { openBotsDatabase, withTransaction } from './db.js';
import { activateBotPlacement } from './fencing-guard.js';
import {
  assertFolderOwnedByBot,
  assertNotWhaleV1Path,
  botMetaDir,
  botsRootDir,
  resolveSafeHomePath,
  sha256Hex,
  writeAtomicFile,
  writeManagedFiles,
} from './fs-home.js';
import { createMemoryFtsAccess } from './memory-fts.js';
import { drainPendingJournalEvents } from './memory-journal.js';
import {
  WHALE_DOMAIN_SCHEMA_VERSION,
  WHALE_SWITCH_ERROR_CODES,
  WhaleDomainCodecError,
  assertNoPlaintextSecretsInFiles,
  assertPhase1SwitchPreconditions,
  collectAllowedBotHomeFiles,
  computeBotStateDigest,
  isAllowedWhaleHomeRelPath,
  isForbiddenWhaleRelPath,
  isTextScanCandidate,
  restoreWorkItemsClosureInTx,
  sha256EqualHex,
  tableExists,
  validateWorkItemClosure,
} from './whale-domain-helpers.js';

export {
  WHALE_DOMAIN_SCHEMA_VERSION,
  WHALE_SWITCH_ERROR_CODES,
  WhaleDomainCodecError,
  computeBotStateDigest,
  isAllowedWhaleHomeRelPath,
  isForbiddenWhaleRelPath,
  validateWorkItemClosure,
};

const SAFE_FOLDER_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u;

/** @param {any} db @param {() => any} fn */
function runReadSnapshot(db, fn) {
  let startedTx = false;
  try {
    db.exec('BEGIN DEFERRED');
    startedTx = true;
  } catch {
    // Already inside a caller transaction; reuse that snapshot.
  }
  try {
    const result = fn();
    if (startedTx) db.exec('COMMIT');
    return result;
  } catch (err) {
    if (startedTx) {
      try { db.exec('ROLLBACK'); } catch { /* Best-effort rollback on read snapshot error. */ }
    }
    throw err;
  }
}

/** @param {any} row */
const cloneRow = (row) => (row ? { ...row } : null);

/** @param {any} row @param {string} botId */
function mapSealedChatRow(row, botId) {
  return {
    sessionId: String(row.session_id),
    botId: String(row.bot_id),
    kind: String(row.kind),
    title: row.title ?? null,
    origin: String(row.origin),
    externalSource: row.external_source ?? null,
    externalId: row.external_id ?? null,
    logicalChatId: row.logical_chat_id ? String(row.logical_chat_id) : (row.kind === 'home' ? `home:${botId}` : String(row.session_id)),
    hostRawSessionId: row.host_raw_session_id ? String(row.host_raw_session_id) : String(row.session_id),
    record: String(row.record ?? '{}'),
    closedAt: row.closed_at ?? null,
    seenAt: row.seen_at ?? null,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

/** @param {any} db @param {string} botId @param {string} sql @param {string[]} requiredTables */
function queryRowsIfTables(db, botId, sql, requiredTables) {
  if (!requiredTables.every((tbl) => tableExists(db, tbl))) return [];
  return db.prepare(sql).all(botId).map(cloneRow);
}

/** @param {any} db @param {string} botId @param {any} fallbackBot */
function readBotDomainSnapshot(db, botId, fallbackBot) {
  return runReadSnapshot(db, () => {
    const freshBotRow = db.prepare('SELECT record FROM bots WHERE id = ?').get(botId);
    const botRecord = freshBotRow ? JSON.parse(String(freshBotRow.record)) : fallbackBot;
    const chats = db.prepare(
      "SELECT * FROM bot_chats WHERE bot_id = ? ORDER BY CASE WHEN kind = 'home' THEN 0 ELSE 1 END, created_at ASC, session_id ASC",
    ).all(botId).map((/** @type {any} */ r) => mapSealedChatRow(r, botId));
    const workItems = queryRowsIfTables(db, botId, 'SELECT * FROM bot_items WHERE owner_bot_id = ? ORDER BY number ASC, uid ASC', ['bot_items']);
    const itemEvents = queryRowsIfTables(db, botId, 'SELECT e.* FROM bot_item_events e JOIN bot_items i ON i.uid = e.item_uid WHERE i.owner_bot_id = ? ORDER BY e.id ASC', ['bot_items', 'bot_item_events']);
    const itemLinks = queryRowsIfTables(db, botId, 'SELECT l.* FROM bot_item_links l JOIN bot_items i ON i.uid = l.item_uid WHERE i.owner_bot_id = ? ORDER BY l.item_uid ASC, l.kind ASC, l.ref ASC', ['bot_items', 'bot_item_links']);
    const itemDependencies = queryRowsIfTables(db, botId, 'SELECT d.* FROM bot_item_dependencies d JOIN bot_items i ON i.uid = d.item_uid WHERE i.owner_bot_id = ? ORDER BY d.item_uid ASC, d.prerequisite_uid ASC', ['bot_items', 'bot_item_dependencies']);
    const itemReviews = queryRowsIfTables(db, botId, 'SELECT r.* FROM bot_item_reviews r JOIN bot_items i ON i.uid = r.item_uid WHERE i.owner_bot_id = ? ORDER BY r.created_at ASC, r.review_uid ASC', ['bot_items', 'bot_item_reviews']);
    return { botRecord, chats, workItems, itemEvents, itemLinks, itemDependencies, itemReviews };
  });
}

/** @param {any} db @param {string} botHome @param {string} botId @param {number} now */
function drainAndVerifyJournalOutbox(db, botHome, botId, now) {
  drainPendingJournalEvents({ db, botHome, botId, at: now });
  if (!tableExists(db, 'bot_journal_outbox')) return;
  const remaining = Number(
    db.prepare('SELECT count(*) AS cnt FROM bot_journal_outbox WHERE bot_id = ? AND projected_at IS NULL').get(botId)?.cnt ?? 0,
  );
  if (remaining > 0) {
    throw new WhaleDomainCodecError(
      WHALE_SWITCH_ERROR_CODES.outboxNotDrained,
      `Bot ${botId} still has ${remaining} unprojected journal outbox event(s)`,
      { botId, remaining },
    );
  }
}

/** @param {any} db @param {string} dshHome @param {string} cleanBotId */
function loadSealableBotContext(db, dshHome, cleanBotId) {
  const botRow = db.prepare('SELECT record FROM bots WHERE id = ?').get(cleanBotId);
  if (!botRow) throw new WhaleDomainCodecError('bot_not_found', `Bot not found: ${cleanBotId}`, { botId: cleanBotId });
  const rawBot = JSON.parse(String(botRow.record));
  const botHome = path.join(botsRootDir(dshHome), rawBot.folder);
  assertNotWhaleV1Path(botHome, dshHome);
  if (!fs.existsSync(botHome)) {
    throw new WhaleDomainCodecError('not_found', `Bot home directory not found: ${botHome}`, { botId: cleanBotId, folder: rawBot.folder });
  }
  assertFolderOwnedByBot(botHome, cleanBotId);
  return { rawBot, botHome };
}

/** @param {any[]} chats @param {string} botId */
function resolveHomeLogicalChatId(chats, botId) {
  const homeChat = chats.find((c) => c.kind === 'home' && !c.closedAt) ?? chats.find((c) => c.kind === 'home') ?? null;
  return homeChat?.logicalChatId || `home:${botId}`;
}

/**
 * Seal a Bot's domain state within a frozen generation for unified ExecutionSwitch.
 *
 * @param {{ dshHome: string, db?: any, botId: string, operationId?: string, sourceEpoch?: number, includeClosedAndActiveSideChats?: boolean, now?: number }} params
 */
export async function sealBotDomainState(params) {
  const { dshHome, botId } = params ?? {};
  if (!dshHome || !botId) {
    throw new WhaleDomainCodecError('invalid_argument', 'sealBotDomainState requires dshHome and botId');
  }
  const cleanBotId = String(botId);
  const now = Number.isFinite(params?.now) ? Number(params.now) : Date.now();
  const sourceEpoch = Number.isInteger(params?.sourceEpoch) && Number(params.sourceEpoch) >= 1 ? Number(params.sourceEpoch) : 1;
  const includeSideChats = params?.includeClosedAndActiveSideChats === true;
  const openedHandle = params?.db ? null : openBotsDatabase({ dshHome });
  const db = params?.db ?? openedHandle?.db;

  try {
    const { rawBot, botHome } = loadSealableBotContext(db, dshHome, cleanBotId);
    assertPhase1SwitchPreconditions(db, rawBot, dshHome, { includeClosedAndActiveSideChats: includeSideChats });
    drainAndVerifyJournalOutbox(db, botHome, cleanBotId, now);

    const { files, textFiles } = collectAllowedBotHomeFiles(botHome);
    assertNoPlaintextSecretsInFiles(textFiles, cleanBotId);

    const snapshot = readBotDomainSnapshot(db, cleanBotId, rawBot);
    validateWorkItemClosure({ botId: cleanBotId, ...snapshot });

    const basePayload = {
      schemaVersion: WHALE_DOMAIN_SCHEMA_VERSION,
      botId: cleanBotId,
      folder: String(snapshot.botRecord.folder),
      name: String(snapshot.botRecord.name),
      homeLogicalChatId: resolveHomeLogicalChatId(snapshot.chats, cleanBotId),
      sourceEpoch,
      ...snapshot,
      files,
      journalOutboxDrained: true,
      ...(includeSideChats ? { includeClosedAndActiveSideChats: true } : {}),
    };
    return Object.freeze({ ...basePayload, botStateDigest: computeBotStateDigest(basePayload) });
  } finally {
    openedHandle?.close();
  }
}

/** Validate the entire domain before the control plane can commit ownership.
 * @param {any} domain @param {string} botId */
export function verifyBotDomainState(domain, botId) {
  validateHydrateDomainInput(domain, botId);
  decodeAndVerifyDomainFiles(domain.files, botId);
  if (!domain.botRecord || domain.botRecord.id !== botId || domain.botRecord.folder !== domain.folder ||
      !Array.isArray(domain.chats) || !Array.isArray(domain.workItems) ||
      !domain.chats.some((/** @type {any} */ chat) => chat.kind === 'home' && chat.botId === botId &&
        chat.sessionId === domain.botRecord.chatSessionId)) {
    throw new WhaleDomainCodecError('BOT_STATE_INVALID', 'Invalid bot or home chat');
  }
  const { files: _files, ...metadata } = domain;
  assertNoPlaintextSecretsInFiles({ 'domain.json': JSON.stringify(metadata) }, botId);
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/iu;

/** @param {any} domain @param {string} botId */
function assertHydrateStateDigest(domain, botId) {
  if (domain.botRecord && typeof domain.botRecord === 'object') {
    const expectedDigest = computeBotStateDigest(domain);
    if (!sha256EqualHex(domain.botStateDigest, expectedDigest)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.digestMismatch, `whaleDomain.botStateDigest mismatch for bot ${botId}`, {
        botId, expectedDigest, actualDigest: domain.botStateDigest,
      });
    }
    return;
  }
  if (typeof domain.botStateDigest !== 'string' || !SHA256_HEX_RE.test(domain.botStateDigest.trim())) {
    throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.digestMismatch, `Invalid file-layer whaleDomain.botStateDigest for bot ${botId}`, {
      botId, actualDigest: domain.botStateDigest,
    });
  }
}

/** @param {any} domain @param {string} botId */
function validateHydrateDomainInput(domain, botId) {
  if (!domain || typeof domain !== 'object') {
    throw new WhaleDomainCodecError('invalid_argument', 'whaleDomain payload is required for hydration');
  }
  if (domain.schemaVersion !== WHALE_DOMAIN_SCHEMA_VERSION) {
    throw new WhaleDomainCodecError('invalid_argument', `Unsupported whaleDomain schemaVersion: ${String(domain.schemaVersion)}`);
  }
  if (String(domain.botId ?? '') !== botId) {
    throw new WhaleDomainCodecError('invalid_argument', `whaleDomain.botId (${domain.botId}) does not match botId (${botId})`);
  }
  if (typeof domain.folder !== 'string' || !SAFE_FOLDER_RE.test(domain.folder) || domain.folder === '_meta') {
    throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.invalidFile, `Invalid bot folder slug: ${String(domain.folder)}`);
  }
  assertHydrateStateDigest(domain, botId);
  if (domain.botRecord || Array.isArray(domain.workItems)) {
    validateWorkItemClosure({
      botId,
      workItems: domain.workItems ?? [],
      itemEvents: domain.itemEvents ?? [],
      itemLinks: domain.itemLinks ?? [],
      itemDependencies: domain.itemDependencies ?? [],
      itemReviews: domain.itemReviews ?? [],
    });
  }
}

/** @param {any[]} files @param {string} botId */
function decodeAndVerifyDomainFiles(files, botId) {
  if (!Array.isArray(files)) {
    throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.invalidFile, 'whaleDomain.files must be an array');
  }
  /** @type {Array<{ relPath: string, buffer: Buffer }>} */
  const verified = [];
  /** @type {Record<string, string>} */
  const textFiles = {};
  const seen = new Set();

  for (const entry of files) {
    const relPath = String(entry?.relPath ?? '');
    if (!isAllowedWhaleHomeRelPath(relPath) || isForbiddenWhaleRelPath(relPath) || seen.has(relPath)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.invalidFile, `Disallowed or duplicate relative path: ${relPath}`, { botId, relPath });
    }
    seen.add(relPath);
    if (typeof entry.contentBase64 !== 'string') {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.invalidFile, `Missing contentBase64 for ${relPath}`);
    }
    const buffer = Buffer.from(entry.contentBase64, 'base64');
    if (buffer.byteLength !== Number(entry.bytes) || !sha256EqualHex(sha256Hex(buffer), entry.sha256)) {
      throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.digestMismatch, `Integrity check failed for ${relPath}`, { relPath });
    }
    verified.push({ relPath, buffer });
    if (isTextScanCandidate(relPath)) textFiles[relPath] = buffer.toString('utf8');
  }
  assertNoPlaintextSecretsInFiles(textFiles, botId);
  return verified;
}

/** @param {string} dshHome @param {string} folder @param {string} botId @param {Array<{ relPath: string, buffer: Buffer }>} verifiedFiles */
function writeHydratedFilesToBotHome(dshHome, folder, botId, verifiedFiles) {
  const botsRoot = botsRootDir(dshHome);
  fs.mkdirSync(botsRoot, { recursive: true });
  const botHome = path.join(botsRoot, folder);
  assertNotWhaleV1Path(botHome, dshHome);
  const relFromRoot = path.relative(path.resolve(botsRoot), path.resolve(botHome));
  if (!relFromRoot || relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) {
    throw new WhaleDomainCodecError(WHALE_SWITCH_ERROR_CODES.invalidFile, `Bot home escapes bots root: ${folder}`);
  }
  fs.mkdirSync(botHome, { recursive: true });
  assertFolderOwnedByBot(botHome, botId);
  for (const file of verifiedFiles) {
    writeAtomicFile(resolveSafeHomePath(botHome, file.relPath, { dshHome }), file.buffer);
  }
  fs.mkdirSync(path.join(botHome, 'memory'), { recursive: true });
  return botHome;
}

/** @param {unknown} v @param {number} fallback */
function positiveIntOr(v, fallback) {
  return Number.isInteger(v) && Number(v) >= 1 ? Number(v) : fallback;
}

/** @param {any} params @param {any} domain @param {string} botId @param {any} [inheritedBot] */
function resolveHydratedHomeSessionId(params, domain, botId, inheritedBot = null) {
  const candidates = [
    params?.preallocatedHomeSessionId,
    params?.rootManifest?.sessions?.[0]?.rawSessionId,
    domain.botRecord?.chatSessionId,
    inheritedBot?.chatSessionId,
    `bot-home-${botId.slice(0, 8)}`,
  ];
  const found = candidates.find((v) => typeof v === 'string' && v.trim());
  if (!found) throw new WhaleDomainCodecError('invalid_argument', 'preallocatedHomeSessionId is required to hydrate home chat');
  return found.trim();
}

/** @param {any} params @param {any} domain @param {string} botId @param {any} [inheritedBot] */
function resolveTargetHostCoords(params, domain, botId, inheritedBot = null) {
  const targetHost = params?.targetHost ?? {};
  const targetHostKind = String(targetHost.kind ?? '').trim() || 'local';
  const defaultHostId = targetHostKind === 'cloud-sandbox' && targetHost.spaceId
    ? `cloud:${targetHost.spaceId}`
    : targetHostKind;
  const fallbackEpoch = positiveIntOr(domain.sourceEpoch, 0) + 1;
  return {
    targetHostKind,
    targetHostId: normalizeBotHostId(targetHost.hostId || defaultHostId),
    targetInstanceId: String(targetHost.instanceId ?? targetHost.targetInstanceId ?? '').trim() || null,
    nextEpoch: positiveIntOr(targetHost.leaseEpoch, Math.max(1, fallbackEpoch)),
    nextSessionId: resolveHydratedHomeSessionId(params, domain, botId, inheritedBot),
    effectiveRootDigest: String(params?.rootDigest ?? '').trim() || domain.botStateDigest,
    snapshotRevision: positiveIntOr(targetHost.snapshotRevision, 1),
  };
}

/** @param {any} params @param {any} domain @param {string} botId @param {number} now @param {any} [inheritedBot] */
function buildHydratedTargetSpec(params, domain, botId, now, inheritedBot = null) {
  const coords = resolveTargetHostCoords(params, domain, botId, inheritedBot);
  const sourceBotRecord = domain.botRecord && typeof domain.botRecord === 'object'
    ? domain.botRecord
    : (inheritedBot && typeof inheritedBot === 'object' ? inheritedBot : {});
  const resolvedName = String(domain.name ?? sourceBotRecord.name ?? botId).trim() || botId;
  const baseNormalized = normalizeBotRecord({
    ...sourceBotRecord,
    id: botId, name: resolvedName, folder: domain.folder, hostId: coords.targetHostId,
    chatSessionId: coords.nextSessionId, firstRun: false, writableDirs: [], skillProjects: [],
    placement: {
      activeHostKind: coords.targetHostKind, activeHostId: coords.targetHostId,
      targetInstanceId: coords.targetInstanceId, leaseEpoch: coords.nextEpoch,
      currentRootDigest: coords.effectiveRootDigest,
      hostState: params?.staging === true ? 'staging' : 'active',
      snapshotRevision: coords.snapshotRevision,
    },
    updatedAt: now,
  }, now);
  if (!baseNormalized) throw new WhaleDomainCodecError('invalid_argument', `Unable to normalize hydrated bot record for ${botId}`);
  return {
    ...coords,
    hydratedBot: {
      ...baseNormalized,
      firstRun: false, writableDirs: [], skillProjects: [], handedPairedWorkspaces: [],
      placement: normalizeBotPlacement(baseNormalized.placement),
    },
  };
}

/** @param {any} db @param {string} botId @param {any[]} chats @param {Record<string, string>} preallocatedSideMap @param {number} now */
function restoreSideChatsInTx(db, botId, chats, preallocatedSideMap, now) {
  /** @type {Map<string, string>} */
  const remap = new Map();
  /** @type {Record<string, string>} */
  const sideChatSessionMap = {};
  const sideChats = (Array.isArray(chats) ? chats : []).filter((/** @type {any} */ c) => c?.kind === 'side');
  if (sideChats.length === 0) return { remap, sideChatSessionMap, sideChatsHydrated: 0 };

  db.prepare("DELETE FROM bot_chats WHERE bot_id = ? AND kind = 'side'").run(botId);
  const upsertSide = db.prepare(`
    INSERT INTO bot_chats (
      session_id, bot_id, kind, title, origin, external_source, external_id,
      logical_chat_id, host_raw_session_id, record, closed_at, seen_at, created_at, updated_at
    ) VALUES (?, ?, 'side', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(session_id) DO UPDATE SET
      bot_id = excluded.bot_id, title = excluded.title, origin = excluded.origin,
      logical_chat_id = excluded.logical_chat_id, host_raw_session_id = excluded.host_raw_session_id,
      record = excluded.record, closed_at = excluded.closed_at, seen_at = excluded.seen_at, updated_at = excluded.updated_at
  `);
  for (const chat of sideChats) {
    const logicalId = String(chat.logicalChatId || chat.sessionId);
    const targetRawId = String(preallocatedSideMap[logicalId] || preallocatedSideMap[chat.sessionId] || chat.sessionId).trim();
    upsertSide.run(
      targetRawId, botId, chat.title ?? null, String(chat.origin || 'side'),
      chat.externalSource ?? null, chat.externalId ?? null,
      logicalId, targetRawId, String(chat.record ?? '{}'),
      chat.closedAt ?? null, chat.seenAt ?? null, Number(chat.createdAt ?? now), Number(chat.updatedAt ?? now),
    );
    remap.set(String(chat.sessionId), targetRawId);
    if (chat.hostRawSessionId) remap.set(String(chat.hostRawSessionId), targetRawId);
    sideChatSessionMap[logicalId] = targetRawId;
  }
  return { remap, sideChatSessionMap, sideChatsHydrated: sideChats.length };
}

/** @param {any} db @param {any} spec @param {any} domain @param {any} params @param {number} now */
function commitHydratedDbState(db, spec, domain, params, now) {
  const { hydratedBot, nextSessionId, targetHostKind, targetHostId, targetInstanceId, nextEpoch, effectiveRootDigest, snapshotRevision } = spec;
  const preallocatedSideMap = params?.preallocatedSideSessionIds && typeof params.preallocatedSideSessionIds === 'object'
    ? params.preallocatedSideSessionIds
    : {};
  const homeLogicalChatId = String(domain.homeLogicalChatId ?? `home:${hydratedBot.id}`).trim() || `home:${hydratedBot.id}`;
  return withTransaction(db, () => {
    db.prepare(`
      INSERT INTO bots (id, folder, name, record, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET folder = excluded.folder, name = excluded.name, record = excluded.record, updated_at = excluded.updated_at
    `).run(hydratedBot.id, hydratedBot.folder, hydratedBot.name, JSON.stringify(hydratedBot), hydratedBot.createdAt, now);

    db.prepare('DELETE FROM bot_global_settings WHERE key = ?').run(`pendingKickoff:${hydratedBot.id}`);
    db.prepare("DELETE FROM bot_chats WHERE bot_id = ? AND kind = 'home' AND session_id != ?").run(hydratedBot.id, nextSessionId);
    db.prepare(`
      INSERT INTO bot_chats (
        session_id, bot_id, kind, title, origin, external_source, external_id,
        logical_chat_id, host_raw_session_id, record, closed_at, seen_at, created_at, updated_at
      ) VALUES (?, ?, 'home', 'Home Chat', 'home', NULL, NULL, ?, ?, '{}', NULL, ?, ?, ?)
      ON CONFLICT(session_id) DO UPDATE SET
        bot_id = excluded.bot_id, kind = 'home', logical_chat_id = excluded.logical_chat_id,
        host_raw_session_id = excluded.host_raw_session_id, closed_at = NULL, updated_at = excluded.updated_at
    `).run(nextSessionId, hydratedBot.id, homeLogicalChatId, nextSessionId, now, hydratedBot.createdAt, now);

    const sideResult = Array.isArray(domain.chats)
      ? restoreSideChatsInTx(db, hydratedBot.id, domain.chats, preallocatedSideMap, now)
      : { remap: new Map(), sideChatSessionMap: {}, sideChatsHydrated: 0 };
    if (domain.botRecord || Array.isArray(domain.workItems)) {
      restoreWorkItemsClosureInTx(db, hydratedBot.id, domain, nextSessionId, now, sideResult.remap);
    }

    const updatedFence = activateBotPlacement(db, hydratedBot.id, {
      activeHostKind: targetHostKind, activeHostId: targetHostId, targetInstanceId,
      leaseEpoch: nextEpoch, currentRootDigest: effectiveRootDigest, snapshotRevision,
      frozenOperationId: params?.staging === true ? (params?.operationId || `staging:${now}`) : null,
      retired: false,
    }, now);

    if (updatedFence && hydratedBot.placement) {
      hydratedBot.placement = { ...hydratedBot.placement, snapshotRevision: updatedFence.snapshotRevision, hostState: updatedFence.hostState };
      db.prepare('UPDATE bots SET record = ?, updated_at = ? WHERE id = ?').run(JSON.stringify(hydratedBot), now, hydratedBot.id);
    }
    return { fence: updatedFence, sideChatsHydrated: sideResult.sideChatsHydrated, sideChatSessionMap: sideResult.sideChatSessionMap };
  });
}

/** @param {any} db @param {any} domain @param {string} botId */
function loadInheritedBotRecord(db, domain, botId) {
  if (domain.botRecord) return null;
  const row = db.prepare('SELECT record FROM bots WHERE id = ?').get(botId);
  return row ? JSON.parse(String(row.record)) : null;
}

/**
 * Hydrate a verified `whaleDomain` snapshot into the target host's filesystem & `bots.db`.
 * Preserves initialized state (`firstRun: false`) and binds the target host's own
 * `preallocatedHomeSessionId` directly without triggering duplicate kickoff.
 *
 * @param {{
 *   dshHome: string, db?: any, botId: string, operationId?: string,
 *   rootManifest?: Record<string, any> | null, rootDigest?: string | null,
 *   whaleDomain?: Record<string, any> | null, targetHost?: Record<string, any> | null,
 *   preallocatedHomeSessionId?: string | null, preallocatedSideSessionIds?: Record<string, string> | null,
 *   staging?: boolean, now?: number,
 * }} params
 */
export async function hydrateBotDomainState(params) {
  const src = params && typeof params === 'object' ? params : /** @type {any} */ ({});
  const { dshHome, botId } = src;
  if (!dshHome || !botId) {
    throw new WhaleDomainCodecError('invalid_argument', 'hydrateBotDomainState requires dshHome and botId');
  }
  const cleanBotId = String(botId);
  const now = Number.isFinite(src.now) ? Number(src.now) : Date.now();
  const domain = src.whaleDomain ?? src.rootManifest?.whaleDomain ?? null;
  validateHydrateDomainInput(domain, cleanBotId);
  const verifiedFiles = decodeAndVerifyDomainFiles(domain.files, cleanBotId);

  const openedHandle = src.db ? null : openBotsDatabase({ dshHome });
  const db = src.db ?? openedHandle?.db;
  try {
    const inheritedBot = loadInheritedBotRecord(db, domain, cleanBotId);
    const botHome = writeHydratedFilesToBotHome(dshHome, domain.folder, cleanBotId, verifiedFiles);
    const spec = buildHydratedTargetSpec(src, domain, cleanBotId, now, inheritedBot);
    writeManagedFiles(botHome, spec.hydratedBot);

    const committed = commitHydratedDbState(db, spec, domain, src, now);
    const fts = createMemoryFtsAccess({ db, metaRoot: botMetaDir(dshHome), readTeamMemoryFile: () => '', now: () => now });
    const ftsIndexed = fts.indexBotMemory({ botId: cleanBotId, homeDir: botHome, at: now });
    return {
      ok: true,
      botId: cleanBotId,
      folder: domain.folder,
      homeDir: botHome,
      homeSessionId: spec.nextSessionId,
      homeLogicalChatId: String(domain.homeLogicalChatId || `home:${cleanBotId}`).trim(),
      botStateDigest: domain.botStateDigest,
      filesHydrated: verifiedFiles.length,
      workItemsHydrated: Array.isArray(domain.workItems) ? domain.workItems.length : 0,
      sideChatsHydrated: committed.sideChatsHydrated,
      sideChatSessionMap: committed.sideChatSessionMap,
      ftsIndexed,
      placement: committed.fence,
      kickoffTriggered: false,
    };
  } finally {
    openedHandle?.close();
  }
}

/**
 * Create a bound `WhaleDomainCodec` instance compatible with `ExecutionSwitchEngine`.
 * @param {{ dshHome?: string, db?: any }} [defaults]
 */
export function createWhaleDomainCodec(defaults = {}) {
  return {
    /** @param {any} ctx */
    sealBotDomainState: (ctx) => sealBotDomainState(/** @type {any} */ ({
      ...(defaults.dshHome ? { dshHome: defaults.dshHome } : {}),
      ...(defaults.db ? { db: defaults.db } : {}),
      ...(ctx ?? {}),
    })),
    /** @param {any} ctx */
    hydrateBotDomainState: (ctx) => hydrateBotDomainState(/** @type {any} */ ({
      ...(defaults.dshHome ? { dshHome: defaults.dshHome } : {}),
      ...(defaults.db ? { db: defaults.db } : {}),
      ...(ctx ?? {}),
    })),
  };
}
