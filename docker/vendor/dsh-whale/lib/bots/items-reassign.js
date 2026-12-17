/**
 * Reassignment, completion-blocking checks, 3-day waiting check-backs, and
 * side-chat item rehoming helpers for `createItemsStore`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { withTransaction } from './db.js';
import { appendDecisionTsv, botsRootDir } from './fs-home.js';
import {
  assertCanBotWrite,
  createTxContext,
  endSnooze,
  isSystemActor,
  itemMutableState,
} from './items-helpers.js';
import {
  BotItemError,
  ITEM_LIMITS,
  isClosedStatus,
  mapItemRow,
  normalizeOptionalText,
  validateActor,
  validateAssigneeKind,
} from './items-validation.js';

/**
 * @param {string | null} dshHomePath
 * @param {any} bStore
 * @param {string} botId
 */
function resolveBotHomeDir(dshHomePath, bStore, botId) {
  if (!dshHomePath || !botId) return null;
  const bot = bStore?.getBot?.(botId);
  if (!bot?.folder) return null;
  return path.join(botsRootDir(dshHomePath), bot.folder);
}

/** @param {any} validActor */
function formatDecisionActor(validActor) {
  if (validActor.kind === 'owner') return 'owner';
  if (validActor.kind === 'bot') return `bot:${validActor.botId}`;
  return `orca:${validActor.why}`;
}

/**
 * @param {any} params
 * @param {string | null} defaultDshHome
 * @param {any} defaultBotsStore
 */
function parseReassignParams(params, defaultDshHome, defaultBotsStore) {
  const p = params ?? {};
  const bStore = p.botsStore ?? defaultBotsStore;
  const resolvedHome = p.dshHome ?? defaultDshHome;
  const rawTo = p.toBotId !== undefined && p.toBotId !== null ? String(p.toBotId).trim() : '';
  const targetKind = p.assigneeKind !== undefined && p.assigneeKind !== null
    ? validateAssigneeKind(p.assigneeKind)
    : (rawTo.toLowerCase() === 'owner' ? 'owner' : 'bot');
  const explicitBotRef = rawTo && rawTo.toLowerCase() !== 'owner' ? rawTo : '';
  if (targetKind === 'bot' && !explicitBotRef) {
    throw new BotItemError('invalid_argument', 'toBotId is required when reassigning to a bot');
  }
  const cleanReason = p.reason !== undefined ? normalizeOptionalText(p.reason, 'reason', ITEM_LIMITS.note) : null;
  return { bStore, resolvedHome, targetKind, explicitBotRef, cleanReason, toChatId: p.toChatId ?? null };
}

/**
 * @param {any} bStore
 * @param {string} ref
 */
function resolveTargetBotRecord(bStore, ref) {
  const targetBot = bStore ? (bStore.getBot?.(ref) ?? bStore.getBotByName?.(ref)) : null;
  if (bStore && !targetBot) {
    throw new BotItemError('not_found', `Target bot not found: ${ref}`);
  }
  return targetBot;
}

/**
 * @param {{ bStore: any, item: any, targetKind: string, explicitBotRef: string, toChatId: string | null }} ctx
 */
function resolveTargetOwnerAndChat({ bStore, item, targetKind, explicitBotRef, toChatId }) {
  if (targetKind === 'owner') {
    if (!explicitBotRef) return { nextOwnerBotId: item.ownerBotId, nextChatId: item.chatId };
    const targetBot = resolveTargetBotRecord(bStore, explicitBotRef);
    return {
      nextOwnerBotId: targetBot ? targetBot.id : explicitBotRef,
      nextChatId: item.chatId,
    };
  }
  const targetBot = resolveTargetBotRecord(bStore, explicitBotRef);
  return {
    nextOwnerBotId: targetBot ? targetBot.id : explicitBotRef,
    nextChatId: toChatId ?? targetBot?.chatSessionId ?? item.chatId,
  };
}

/**
 * @param {{ resolvedHome: string | null, bStore: any, txResult: any, validActor: any, targetKind: string, cleanReason: string | null, now: number }} ctx
 */
function writeReassignAuditTrails({ resolvedHome, bStore, txResult, validActor, targetKind, cleanReason, now }) {
  /** @type {Map<string, string>} */
  const auditDirs = new Map();
  for (const bid of [txResult.item.ownerBotId, txResult.previousOwnerBotId]) {
    if (!bid || auditDirs.has(bid)) continue;
    const homeDir = resolveBotHomeDir(resolvedHome, bStore, bid);
    if (homeDir && fs.existsSync(homeDir)) auditDirs.set(bid, homeDir);
  }
  const decision = targetKind === 'owner' ? 'reassigned_to_owner' : `reassigned_to_${txResult.item.ownerBotId}`;
  const evidence = `from=${txResult.previousOwnerBotId}(${txResult.previousAssigneeKind}) to=${txResult.item.ownerBotId}(${targetKind})`;
  const actorStr = formatDecisionActor(validActor);
  for (const [bid, homeDir] of auditDirs.entries()) {
    try {
      appendDecisionTsv(homeDir, txResult.item.uid, {
        actor: actorStr,
        phase: 'reassign',
        decision,
        evidence,
        notes: cleanReason ?? '',
      }, { botId: bid, now });
    } catch {
      // Best-effort TSV audit row should not abort committed DB reassignment.
    }
  }
}

/** @param {any} rec @param {any} item @param {any} bot */
function automationRecordMatchesItem(rec, item, bot) {
  if (!rec || typeof rec !== 'object') return false;
  if (
    rec.itemUid === item.uid
    || rec.waitItemUid === item.uid
    || rec.targetItemUid === item.uid
    || rec.resultsTo?.itemUid === item.uid
  ) {
    return true;
  }
  if (!rec.chatId || rec.chatId !== item.chatId) return false;
  if (bot?.chatSessionId && rec.chatId === bot.chatSessionId) return false;
  return Boolean(rec.once || (Array.isArray(rec.triggers) && rec.triggers.length > 0));
}

/**
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} bid
 * @param {string} fromSid
 * @param {string} toSid
 * @param {string[]} itemUids
 */
function rehomeOwedMailInDb(db, bid, fromSid, toSid, itemUids) {
  const owedAskedRows = db.prepare(`
    SELECT e.id, e.data
    FROM bot_item_events e
    JOIN bot_items i ON i.uid = e.item_uid
    WHERE i.owner_bot_id = ?
      AND e.mail = 'owed'
      AND json_extract(e.data, '$.askedInConversation') = ?
  `).all(bid, fromSid);
  const updateEventDataStmt = db.prepare('UPDATE bot_item_events SET data = ? WHERE id = ?');
  for (const row of owedAskedRows) {
    try {
      const parsed = JSON.parse(String(row.data ?? '{}'));
      if (parsed && typeof parsed === 'object') {
        parsed.askedInConversation = toSid;
        updateEventDataStmt.run(JSON.stringify(parsed), row.id);
      }
    } catch {
      // Ignore malformed JSON row.
    }
  }
  const itemOwedCount = itemUids.length > 0
    ? Number(db.prepare(`
      SELECT count(*) AS cnt
      FROM bot_item_events
      WHERE mail = 'owed' AND item_uid IN (SELECT value FROM json_each(?))
    `).get(JSON.stringify(itemUids))?.cnt ?? 0)
    : 0;
  return Math.max(owedAskedRows.length, itemOwedCount);
}

/**
 * Build reassignment, completion-blocking, waiting-check-back, and chat-rehoming
 * operations bound to the parent `createItemsStore` primitives.
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   defaultDshHome: string | null,
 *   defaultBotsStore: any,
 *   options: any,
 *   assertWritable: () => void,
 *   requireItem: (uid: string) => any,
 *   persistItemMeta: (item: any, fields: any, tx: any, now: number) => void,
 *   selectByUid: any,
 *   selectWaitingUncheckedStmt: any,
 * }} deps
 */
export function createItemReassignOps(deps) {
  const {
    db,
    defaultDshHome,
    defaultBotsStore,
    options,
    assertWritable,
    requireItem,
    persistItemMeta,
    selectByUid,
    selectWaitingUncheckedStmt,
  } = deps;

  /** @param {string} uid */
  function findOpenLinkedWorkers(uid) {
    try {
      return db.prepare(`
        SELECT w.id, w.dispatch_id, w.task_id
        FROM bot_item_links l
        JOIN bot_work w ON (w.dispatch_id = l.ref OR w.id = l.ref OR w.task_id = l.ref)
        WHERE l.item_uid = ? AND l.kind = 'dispatch' AND w.closed_at IS NULL
        LIMIT 10
      `).all(String(uid));
    } catch {
      return [];
    }
  }

  /** @param {any} item @param {any} params @param {number} now */
  function assertCanCompleteItem(item, params, now) {
    const force = params?.force === true;
    const reason = typeof params?.reason === 'string' ? params.reason.trim() : '';
    if (force && reason.length > 0) return;

    const openWorkers = findOpenLinkedWorkers(item.uid);
    if (openWorkers.length > 0) {
      throw new BotItemError(
        'open_work_blocking',
        `Cannot mark item ${item.uid} as done while ${openWorkers.length} linked worker(s) are still open.`,
        {
          uid: item.uid,
          blockingKind: 'open_workers',
          workIds: openWorkers.map((/** @type {any} */ w) => w.id),
        },
      );
    }

    if (item.status === 'waiting') {
      const waitUntil = item.waitUntil === null || item.waitUntil === undefined ? null : Number(item.waitUntil);
      if (waitUntil === null || waitUntil > now) {
        throw new BotItemError(
          'open_work_blocking',
          `Cannot mark item ${item.uid} as done while its waiting period is still active.`,
          {
            uid: item.uid,
            blockingKind: 'waiting',
            waitUntil,
          },
        );
      }
    }
  }

  /**
   * Reassign an open Work Item to another bot on the same machine or to `'owner'`.
   * Appends a `'reassigned'` event, writes `decisions/<uid>.tsv` audit trail,
   * and queues wake mail (`mail = 'owed'`) when reassigned to a Bot.
   * @param {string} id
   * @param {{ toBotId?: string | null, assigneeKind?: 'bot' | 'owner', reason?: string | null, toChatId?: string | null, dshHome?: string | null, botsStore?: any }} [params]
   * @param {any} [actor]
   * @param {number} [now]
   */
  function reassignItem(id, params = {}, actor = { kind: 'owner' }, now = Date.now()) {
    assertWritable();
    const validActor = validateActor(actor);
    const { bStore, resolvedHome, targetKind, explicitBotRef, cleanReason, toChatId } = parseReassignParams(
      params,
      defaultDshHome,
      defaultBotsStore,
    );

    const txResult = withTransaction(db, () => {
      const item = requireItem(id);
      assertCanBotWrite(validActor, item);
      if (isClosedStatus(item.status)) {
        throw new BotItemError('item_closed', `Cannot reassign closed item ${item.uid}`, { uid: item.uid });
      }
      const { nextOwnerBotId, nextChatId } = resolveTargetOwnerAndChat({
        bStore,
        item,
        targetKind,
        explicitBotRef,
        toChatId,
      });
      const mail = targetKind === 'bot' && (nextOwnerBotId !== item.ownerBotId || item.assigneeKind !== 'bot')
        ? 'owed'
        : null;
      const tx = createTxContext(db, item.uid);
      const next = itemMutableState(item);
      next.ownerBotId = nextOwnerBotId;
      next.chatId = nextChatId;
      next.assigneeKind = targetKind;
      if (!isSystemActor(validActor)) next.lastActivityAt = now;
      endSnooze(next, tx, validActor, now, 'reassigned');

      const evData = {
        fromBotId: item.ownerBotId,
        fromAssigneeKind: item.assigneeKind || 'bot',
        toBotId: nextOwnerBotId,
        assigneeKind: targetKind,
        toChatId: nextChatId,
        ...(cleanReason ? { reason: cleanReason } : {}),
      };
      const ev = tx.append('reassigned', validActor, evData, mail, now);
      persistItemMeta(item, next, tx, now);
      return {
        item: requireItem(item.uid),
        event: ev,
        events: tx.events,
        previousOwnerBotId: item.ownerBotId,
        previousAssigneeKind: item.assigneeKind || 'bot',
        mailQueued: mail === 'owed',
      };
    }, { readOnlyCode: 'items_read_only' });

    writeReassignAuditTrails({ resolvedHome, bStore, txResult, validActor, targetKind, cleanReason, now });
    if (typeof options?.onItemReassigned === 'function') {
      try { options.onItemReassigned(txResult.item, txResult.event); } catch { /* Best-effort hook. */ }
    }
    return txResult;
  }

  /** @param {any} item @param {((it: any) => boolean) | null} customHasTrigger */
  function itemHasActiveTrigger(item, customHasTrigger) {
    if (typeof customHasTrigger === 'function' && customHasTrigger(item)) return true;
    if (findOpenLinkedWorkers(item.uid).length > 0) return true;
    try {
      const rows = db.prepare('SELECT id, record FROM bot_automations WHERE bot_id = ? AND enabled = 1').all(item.ownerBotId);
      const bot = defaultBotsStore?.getBot?.(item.ownerBotId);
      for (const row of rows) {
        let rec = null;
        try { rec = JSON.parse(String(row.record ?? '{}')); } catch { rec = null; }
        if (automationRecordMatchesItem(rec, item, bot)) return true;
      }
    } catch {
      // Optional table `bot_automations` may be absent in standalone DB tests.
    }
    return false;
  }

  /** @param {string} uid @param {number} now */
  function checkBackWaitingCandidate(uid, now) {
    return withTransaction(db, () => {
      const fresh = mapItemRow(selectByUid.get(uid));
      if (!fresh || fresh.status !== 'waiting' || fresh.waitCheckedAt !== null) return null;
      const actor = { kind: 'orca', why: 'waiting_check_back' };
      const tx = createTxContext(db, fresh.uid);
      const noteHint = fresh.waitNote ? ` (${fresh.waitNote})` : '';
      const text = `[3-day check-back] Waiting item has had no active trigger for 3 days${noteHint}. Review whether to resume, follow up, or close.`;
      const ev = tx.append('commented', actor, {
        text,
        checkBack: true,
        ...(fresh.waitNote ? { waitNote: fresh.waitNote } : {}),
        ...(fresh.waitUntil !== null ? { waitUntil: fresh.waitUntil } : {}),
      }, 'owed', now);
      const next = itemMutableState(fresh);
      next.waitCheckedAt = now;
      // System check-back must NOT reset `last_activity_at`.
      persistItemMeta(fresh, next, tx, now);
      return { item: requireItem(fresh.uid), event: ev };
    }, { readOnlyCode: 'items_read_only' });
  }

  /** @param {any} candidate @param {number} now @param {number} checkBackMs */
  function isWaitingCheckBackDue(candidate, now, checkBackMs) {
    if (!candidate) return false;
    const waitingSince = Math.min(Number(candidate.lastActivityAt ?? 0), Number(candidate.updatedAt ?? 0))
      || Number(candidate.lastActivityAt ?? 0);
    return (now - waitingSince) >= checkBackMs;
  }

  /** @param {{ now?: number, checkBackMs?: number, hasTrigger?: ((item: any) => boolean) | null, onCheckBack?: ((entry: { item: any, event: any }) => void) | null }} [opts] */
  function sweepWaitingCheckBacks(opts = {}) {
    assertWritable();
    const now = Number.isFinite(opts?.now) ? Number(opts.now) : Date.now();
    const checkBackMs = Number.isFinite(opts?.checkBackMs) && Number(opts.checkBackMs) > 0
      ? Number(opts.checkBackMs)
      : ITEM_LIMITS.waitCheckBackMs;
    const hasTriggerFn = typeof opts?.hasTrigger === 'function' ? opts.hasTrigger : null;
    const onCheckBackFn = typeof opts?.onCheckBack === 'function' ? opts.onCheckBack : null;

    const candidates = selectWaitingUncheckedStmt.all().map(mapItemRow);
    /** @type {Array<{ item: any, event: any }>} */
    const checked = [];
    let skippedWithTrigger = 0;

    for (const candidate of candidates) {
      if (!isWaitingCheckBackDue(candidate, now, checkBackMs)) continue;
      if (itemHasActiveTrigger(candidate, hasTriggerFn)) {
        skippedWithTrigger += 1;
        continue;
      }
      const res = checkBackWaitingCandidate(candidate.uid, now);
      if (!res) continue;
      checked.push(res);
      if (onCheckBackFn) {
        try { onCheckBackFn(res); } catch { /* Best-effort check-back hook. */ }
      }
    }

    return {
      checkedCount: checked.length,
      checkedItemUids: checked.map((c) => c.item.uid),
      skippedWithTrigger,
      items: checked.map((c) => c.item),
      events: checked.map((c) => c.event),
    };
  }

  /**
   * Atomically rebind open items and undelivered owed mail from `fromSessionId` to `toSessionId`.
   * Preserves `last_activity_at` so handover does not artificially reset staleness clocks.
   * @param {string} botId
   * @param {string} fromSessionId
   * @param {string} toSessionId
   * @param {number} [now]
   */
  function rehomeChatItems(botId, fromSessionId, toSessionId, now = Date.now()) {
    assertWritable();
    const bid = String(botId ?? '').trim();
    const fromSid = String(fromSessionId ?? '').trim();
    const toSid = String(toSessionId ?? '').trim();
    if (!bid || !fromSid || !toSid || fromSid === toSid) {
      return { movedItemsCount: 0, itemUids: [], movedMailEvents: 0 };
    }
    return withTransaction(db, () => {
      const openRows = db.prepare(
        "SELECT uid FROM bot_items WHERE owner_bot_id = ? AND chat_id = ? AND status NOT IN ('done', 'canceled')",
      ).all(bid, fromSid);
      const itemUids = openRows.map((/** @type {any} */ r) => String(r.uid));
      const updateItemChatStmt = db.prepare(
        'UPDATE bot_items SET chat_id = ?, updated_at = max(updated_at, ?) WHERE uid = ?',
      );
      for (const uid of itemUids) {
        updateItemChatStmt.run(toSid, now, uid);
      }
      const movedMailEvents = rehomeOwedMailInDb(db, bid, fromSid, toSid, itemUids);
      return { movedItemsCount: itemUids.length, itemUids, movedMailEvents };
    }, { readOnlyCode: 'items_read_only' });
  }

  return {
    assertCanCompleteItem,
    reassignItem,
    sweepWaitingCheckBacks,
    rehomeChatItems,
  };
}
