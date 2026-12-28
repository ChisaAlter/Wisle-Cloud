/**
 * Bot Work Items SQLite store with zero-trust `applyItemCommand(command, principal)`
 * single write source of truth, DAG dependency checks, two-phase publish reviews,
 * and same-transaction `bot_journal_outbox` writes on top of `bots.db` (Schema v6).
 */
import { isDatabaseReadOnly, isDatabaseReconciling, withTransaction } from './db.js';
import { createItemQueries } from './items-queries.js';
import { createItemReassignOps } from './items-reassign.js';
import { createItemCommandProcessor } from './items-commands.js';
import { createItemReviewOps } from './items-reviews.js';
import { assertBotItemAttach } from './items-helpers.js';
import {
  BotItemError,
  CROSS_BOT_ATTACH_LINK_KINDS,
  ITEM_LIMITS,
  ITEM_STATUSES,
  OPEN_ITEM_STATUSES,
  formatAskAsText,
  formatEventId,
  isClosedStatus,
  mapItemRow,
  mapLinkRow,
  parseEventId,
  validateAsk,
  validatePrincipal,
  validateStatus,
} from './items-validation.js';

export {
  BotItemError,
  CROSS_BOT_ATTACH_LINK_KINDS,
  ITEM_LIMITS,
  ITEM_STATUSES,
  OPEN_ITEM_STATUSES,
  assertBotItemAttach,
  formatAskAsText,
  formatEventId,
  parseEventId,
  validateAsk,
};

/**
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{
 *   dshHome?: string | null,
 *   botsStore?: any,
 *   verifyProfiles?: any,
 *   gitManager?: any,
 *   onItemClosed?: (item: any, event: any) => void,
 *   onItemReassigned?: (item: any, event: any) => void,
 * }} [options]
 */
export function createItemsStore(db, options = {}) {
  const queries = createItemQueries(db);
  const defaultDshHome = options?.dshHome ?? null;
  const defaultBotsStore = options?.botsStore ?? null;
  /** @type {Set<(item: any, event: any) => void>} */
  const closeListeners = new Set();
  if (typeof options?.onItemClosed === 'function') {
    closeListeners.add(options.onItemClosed);
  }

  function assertWritable() {
    if (isDatabaseReconciling(db)) {
      throw new BotItemError(
        'items_unavailable',
        'Work items store is awaiting startup reconciliation of hanging publishing reviews.',
      );
    }
    if (isDatabaseReadOnly(db)) {
      throw new BotItemError(
        'items_read_only',
        'Work items store is in read-only mode because the database schema is newer than this client.',
      );
    }
  }

  /** @param {any} item @param {any} event */
  function notifyItemClosed(item, event) {
    if (!item || !event || closeListeners.size === 0) return;
    for (const listener of [...closeListeners]) {
      try {
        listener(item, event);
      } catch {
        // Best-effort post-commit hook must not break committed DB state.
      }
    }
  }

  /** @param {(item: any, event: any) => void} fn */
  function onItemClosed(fn) {
    if (typeof fn !== 'function') return () => {};
    closeListeners.add(fn);
    return () => { closeListeners.delete(fn); };
  }

  const selectByUid = db.prepare('SELECT * FROM bot_items WHERE uid = ?');
  const selectByNumber = db.prepare('SELECT * FROM bot_items WHERE number = ?');
  const selectNextNumber = db.prepare('SELECT coalesce(max(number), 0) + 1 AS next FROM bot_items');
  const countLinksStmt = db.prepare('SELECT count(*) AS cnt FROM bot_item_links WHERE item_uid = ?');
  const insertLinkStmt = db.prepare(
    'INSERT OR IGNORE INTO bot_item_links (item_uid, kind, ref, added_event, meta) VALUES (?, ?, ?, ?, ?)',
  );
  const selectLinksWithMetaStmt = db.prepare(
    'SELECT kind, ref, added_event, meta FROM bot_item_links WHERE item_uid = ? ORDER BY added_event ASC, kind ASC, ref ASC',
  );
  const selectLinksByUidsWithMetaStmt = db.prepare(`
    SELECT l.item_uid, l.kind, l.ref, l.added_event, l.meta
    FROM bot_item_links l
    JOIN json_each(?) u ON u.value = l.item_uid
    ORDER BY l.added_event ASC, l.kind ASC, l.ref ASC
  `);
  const selectEventById = db.prepare('SELECT * FROM bot_item_events WHERE id = ?');
  const selectLastStatusEvent = db.prepare(
    "SELECT * FROM bot_item_events WHERE item_uid = ? AND kind = 'status' ORDER BY id DESC LIMIT 1",
  );
  const selectRequestIdDup = db.prepare(
    "SELECT * FROM bot_item_events WHERE item_uid = ? AND kind = 'commented' AND json_extract(data, '$.requestId') = ? LIMIT 1",
  );
  const selectRecentOwnerCommentsStmt = db.prepare(
    "SELECT * FROM bot_item_events WHERE item_uid = ? AND kind = 'commented' AND json_extract(actor, '$.kind') = 'owner' AND created_at >= ? AND created_at <= ? ORDER BY id DESC LIMIT 10",
  );
  const selectAnsweredQuestionDupStmt = db.prepare(
    "SELECT * FROM bot_item_events WHERE item_uid = ? AND kind = 'commented' AND json_extract(actor, '$.kind') = 'owner' AND json_extract(data, '$.answers') = ? ORDER BY id DESC LIMIT 1",
  );
  const markItemOwedMailSentStmt = db.prepare(
    "UPDATE bot_item_events SET mail = 'sent' WHERE item_uid = ? AND mail = 'owed'",
  );
  const checkSnoozeConflictStmt = db.prepare(
    "SELECT 1 FROM bot_item_events WHERE item_uid = ? AND id > ? AND kind = 'status' AND json_extract(actor, '$.kind') != 'owner' LIMIT 1",
  );
  const selectWorkOwnerByDispatch = db.prepare(
    'SELECT bot_id FROM bot_work WHERE dispatch_id = ? ORDER BY created_at DESC LIMIT 1',
  );
  const selectWaitingUncheckedStmt = db.prepare(
    "SELECT * FROM bot_items WHERE status = 'waiting' AND wait_checked_at IS NULL ORDER BY last_activity_at ASC, number ASC",
  );
  const selectReceiptStmt = db.prepare(
    'SELECT args_digest, result_json FROM bot_item_command_receipts WHERE principal_key = ? AND request_id = ?',
  );
  const insertReceiptStmt = db.prepare(`
    INSERT INTO bot_item_command_receipts (principal_key, request_id, args_digest, result_json, committed_at)
    VALUES (?, ?, ?, ?, ?)
  `);

  /** @param {string} ref */
  function resolveUidRef(ref) {
    const raw = String(ref ?? '').trim();
    const numMatch = /^#(\d+)$/.exec(raw);
    if (numMatch) {
      const found = mapItemRow(selectByNumber.get(Number(numMatch[1])));
      if (found) return found.uid;
    }
    return raw;
  }

  /** @param {string} dispatchRef @returns {string | null} */
  function lookupDispatchOwner(dispatchRef) {
    try {
      const row = selectWorkOwnerByDispatch.get(String(dispatchRef));
      return row?.bot_id != null ? String(row.bot_id) : null;
    } catch {
      return null;
    }
  }

  /** @param {string} uid */
  function requireItem(uid) {
    const resolved = resolveUidRef(uid);
    const item = mapItemRow(selectByUid.get(resolved));
    if (!item) throw new BotItemError('not_found', `Item not found: ${uid}`);
    return item;
  }

  /** @param {string} uid @param {Array<{ kind: string, ref: string, meta?: any }>} validatedLinks @param {number} eventId */
  function insertItemLinks(uid, validatedLinks, eventId) {
    const existingCount = Number(countLinksStmt.get(uid)?.cnt ?? 0);
    /** @type {Array<{ kind: string, ref: string, meta?: any }>} */
    const added = [];
    for (const entry of validatedLinks) {
      const metaJson = entry.meta ? JSON.stringify(entry.meta) : null;
      const info = insertLinkStmt.run(uid, entry.kind, entry.ref, eventId, metaJson);
      if (Number(info.changes ?? 0) > 0) added.push(entry);
    }
    if (existingCount + added.length > ITEM_LIMITS.links) {
      throw new BotItemError('invalid_argument', `Item cannot exceed ${ITEM_LIMITS.links} links`);
    }
    return added;
  }

  /** @param {any} item @param {any} fields @param {any} tx @param {number} now */
  function persistItemMeta(item, fields, tx, now) {
    const merged = { ...item, ...fields };
    const syncMetaJson = merged.syncMeta ? JSON.stringify(merged.syncMeta) : null;
    db.prepare(`
      UPDATE bot_items SET
        owner_bot_id = ?, chat_id = ?, title = ?, description = ?, done_means = ?, status = ?,
        question_event = ?, close_note = ?, version = ?, last_event_id = ?,
        others_last_event_id = ?, snoozed_until = ?,
        wait_note = ?, wait_until = ?, wait_checked_at = ?, assignee_kind = ?,
        node_kind = ?, parent_uid = ?, offered_session_id = ?, executor_ref = ?,
        execution_fence = ?, lease_until = ?, lease_boot_epoch = ?, accepted_review_uid = ?,
        sync_meta = ?, last_activity_at = ?, updated_at = ?, closed_at = ?
      WHERE uid = ?
    `).run(
      merged.ownerBotId, merged.chatId, merged.title, merged.description, merged.doneMeans, merged.status,
      merged.questionEvent, merged.closeNote, item.version + tx.versionDelta, tx.lastEventId || item.lastEventId,
      Math.max(item.othersLastEventId, tx.othersLastEventId), merged.snoozedUntil,
      merged.waitNote ?? null, merged.waitUntil ?? null, merged.waitCheckedAt ?? null,
      merged.assigneeKind || 'bot', merged.nodeKind || 'task',
      merged.parentUid ?? null, merged.offeredSessionId ?? null, merged.executorRef ?? null,
      Number(merged.executionFence ?? 0), merged.leaseUntil ?? null, merged.leaseBootEpoch ?? null,
      merged.acceptedReviewUid ?? null, syncMetaJson, merged.lastActivityAt ?? now, now, merged.closedAt, item.uid,
    );
  }

  const reassignOps = createItemReassignOps({
    db,
    defaultDshHome,
    defaultBotsStore,
    options,
    assertWritable,
    requireItem,
    persistItemMeta,
    selectByUid,
    selectWaitingUncheckedStmt,
  });

  /** @param {any} item @param {number} now @param {{ force?: boolean, reason?: string | null }} [opts] */
  function assertNoOpenBlocking(item, now, opts = {}) {
    reassignOps.assertCanCompleteItem(item, opts, now);
  }

  const reviewOps = createItemReviewOps({
    db,
    assertWritable,
    requireItem,
    persistItemMeta,
    markItemOwedMailSentStmt,
    assertNoOpenBlocking,
    verifyProfiles: options?.verifyProfiles ?? null,
    gitManager: options?.gitManager ?? null,
  });

  const { applyItemCommand } = createItemCommandProcessor({
    db,
    assertWritable,
    requireItem,
    persistItemMeta,
    insertItemLinks,
    lookupDispatchOwner,
    assertNoOpenBlocking,
    notifyItemClosed,
    reviewOps,
    stmts: {
      selectNextNumber,
      selectEventById,
      selectLastStatusEvent,
      selectRequestIdDup,
      selectRecentOwnerCommentsStmt,
      selectAnsweredQuestionDupStmt,
      markItemOwedMailSentStmt,
      checkSnoozeConflictStmt,
      selectReceiptStmt,
      insertReceiptStmt,
    },
  });

  /** @param {string} uid */
  function links(uid) {
    return selectLinksWithMetaStmt.all(String(uid)).map(mapLinkRow);
  }

  /** @param {string[] | Record<string, any>} [uidsOrFilters] @param {{ now?: number }} [viewOpts] */
  function viewRows(uidsOrFilters = {}, viewOpts = {}) {
    return withDelivery(queries.viewRows(uidsOrFilters, viewOpts));
  }

  /** @param {Record<string, any>} filters */
  function listView(filters) {
    const now = Date.now();
    const page = queries.list({ ...filters, now });
    return { ...page, items: withDelivery(queries.hydrateItems(page.items, now)) };
  }

  /** @param {any[]} rows */
  function withDelivery(rows) {
    if (rows.length === 0) return rows;
    const uidsJson = JSON.stringify(rows.map((r) => r.uid));
    /** @type {Map<string, any[]>} */
    const metaLinksByUid = new Map();
    for (const raw of selectLinksByUidsWithMetaStmt.all(uidsJson)) {
      const uid = String(raw.item_uid);
      const list = metaLinksByUid.get(uid) ?? [];
      list.push(mapLinkRow(raw));
      metaLinksByUid.set(uid, list);
    }
    return rows.map((row) => ({
      ...row,
      links: metaLinksByUid.get(row.uid) ?? row.links,
      ...(row.status === 'review' ? { activeReview: reviewOps.getActiveReview(row.uid) } : {}),
    }));
  }

  /** @param {string} itemUid */
  function listDependencies(itemUid) {
    const uid = resolveUidRef(itemUid);
    return db.prepare(`
      SELECT d.item_uid, d.prerequisite_uid, d.created_at, p.number, p.title, p.status, p.legacy_done, p.accepted_review_uid
      FROM bot_item_dependencies d
      JOIN bot_items p ON p.uid = d.prerequisite_uid
      WHERE d.item_uid = ?
      ORDER BY d.created_at ASC
    `).all(uid).map((row) => ({
      itemUid: row.item_uid,
      prerequisiteUid: row.prerequisite_uid,
      createdAt: row.created_at,
      number: row.number,
      title: row.title,
      status: row.status,
      legacyDone: Boolean(row.legacy_done),
      acceptedReviewUid: row.accepted_review_uid ?? null,
    }));
  }

  /** @param {{ botId?: string | null, pendingOnly?: boolean, limit?: number }} [opts] */
  function listJournalOutbox({ botId = null, pendingOnly = false, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (botId) {
      clauses.push('bot_id = ?');
      params.push(String(botId));
    }
    if (pendingOnly) clauses.push('projected_at IS NULL');
    const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const safeLimit = Math.min(Math.max(1, Number(limit) || 100), 500);
    return db.prepare(`SELECT * FROM bot_journal_outbox ${whereSql} ORDER BY id ASC LIMIT ?`)
      .all(...params, safeLimit)
      .map((row) => ({
        id: row.id,
        botId: row.bot_id,
        itemUid: row.item_uid,
        terminalVersion: row.terminal_version,
        eventType: row.event_type,
        payload: JSON.parse(String(row.payload_json)),
        createdAt: row.created_at,
        projectedAt: row.projected_at ?? null,
      }));
  }

  function markMailSent(eventIds) {
    assertWritable();
    if (!Array.isArray(eventIds) || eventIds.length === 0) return 0;
    const ids = eventIds.map((v) => parseEventId(v)).filter((v) => v !== null);
    if (ids.length === 0) return 0;
    return withTransaction(db, () => {
      const stmt = db.prepare("UPDATE bot_item_events SET mail = 'sent' WHERE id = ? AND mail = 'owed'");
      let updated = 0;
      for (const id of ids) updated += Number(stmt.run(id).changes ?? 0);
      return updated;
    }, { readOnlyCode: 'items_read_only' });
  }

  // ---- Thin adapters strictly delegating through `applyItemCommand` ----

  /** @param {any} params @param {any} actor @param {number} [now] */
  function add(params, actor, now = Date.now()) {
    return applyItemCommand({ ...(params ?? {}), type: 'create' }, actor, { now });
  }

  /** @param {string} uid @param {any} params @param {any} actor @param {number} [now] */
  function set(uid, params, actor, now = Date.now()) {
    return applyItemCommand({ ...(params ?? {}), type: 'update', uid }, actor, { now });
  }

  /** @param {string} uid @param {any} params @param {any} actor @param {number} [now] */
  function comment(uid, params, actor, now = Date.now()) {
    return applyItemCommand({ ...(params ?? {}), type: 'comment', uid }, actor, { now });
  }

  /** @param {string} uid @param {any} params @param {any} actor @param {number} [now] */
  function close(uid, params, actor, now = Date.now()) {
    const status = validateStatus(params?.status);
    if (!isClosedStatus(status)) {
      throw new BotItemError('invalid_argument', 'close status must be done or canceled');
    }
    const current = requireItem(uid);
    if (isClosedStatus(current.status)) {
      throw new BotItemError('item_closed', `Item ${uid} is already closed`);
    }
    if (status === 'canceled') {
      return applyItemCommand({ type: 'cancel', uid, reason: params?.reason, note: params?.note }, actor, { now });
    }
    if (actor?.kind === 'owner' && current.nodeKind === 'task') {
      return applyItemCommand({
        type: 'owner_accept',
        uid,
        note: params?.note,
        ...(params?.force === true ? { force: true, reason: params?.reason } : {}),
      }, actor, { now });
    }
    return applyItemCommand({
      type: 'update',
      uid,
      status: 'done',
      note: params?.note,
      ...(params?.force === true ? { force: true, reason: params?.reason } : {}),
    }, actor, { now });
  }

  /** @param {string} uid @param {any} linksInput @param {any} actor @param {number} [now] @param {any} [linkOptions] */
  function link(uid, linksInput, actor, now = Date.now(), linkOptions = {}) {
    return applyItemCommand({ type: 'link', uid, links: linksInput }, actor, {
      now,
      isDispatchOwnedBy: linkOptions?.isDispatchOwnedBy,
    });
  }

  /** @param {string} uid @param {string} dispatchRef @param {any} [chatIdOrOptions] @param {number} [nowArg] @param {any} [extraOptions] */
  function linkStartedWorker(uid, dispatchRef, chatIdOrOptions = null, nowArg = Date.now(), extraOptions = {}) {
    const opts = (chatIdOrOptions && typeof chatIdOrOptions === 'object')
      ? chatIdOrOptions
      : { chatId: chatIdOrOptions, ...(extraOptions ?? {}) };
    const now = Number.isFinite(opts.now) ? opts.now : nowArg;
    return applyItemCommand(
      {
        type: 'start_work_lease',
        uid,
        dispatchRef,
        chatId: opts.chatId ?? null,
        starterBotId: opts.botId ?? null,
        leaseMs: opts.leaseMs,
        leaseBootEpoch: opts.leaseBootEpoch,
      },
      { kind: 'host', why: 'worker_started' },
      { now },
    );
  }

  /** @param {string} uid @param {any} params @param {number} [now] */
  function recordWorkerReceipt(uid, params, now = Date.now()) {
    return applyItemCommand(
      { ...(params ?? {}), type: 'record_worker_receipt', uid, receiptRequestId: params?.requestId },
      { kind: 'host', why: 'worker_settled' },
      { now },
    );
  }

  /** @param {string} uid @param {any} params @param {any} [actor] @param {number} [now] */
  function ownerComment(uid, params, actor, now = Date.now()) {
    const principal = actor !== undefined ? actor : { kind: 'owner' };
    return applyItemCommand({ ...(params ?? {}), type: 'owner_comment', uid }, principal, { now });
  }

  /** @param {string | string[]} uidsInput @param {any} params @param {any} [actor] @param {number} [now] */
  function ownerStatus(uidsInput, params, actor, now = Date.now()) {
    const principal = actor !== undefined ? actor : { kind: 'owner' };
    const uids = Array.isArray(uidsInput) ? uidsInput : [uidsInput];
    return applyItemCommand(
      {
        type: 'owner_status',
        uids,
        status: params?.status,
        reason: params?.reason,
        note: params?.note,
        ...(params?.force === true ? { force: true } : {}),
      },
      principal,
      { now },
    );
  }

  /** @param {{ items: any[], until: number | null }} payload @param {any} [actor] @param {number} [now] */
  function ownerSnooze({ items: targets, until }, actor, now = Date.now()) {
    const principal = actor !== undefined ? actor : { kind: 'owner' };
    return applyItemCommand({ type: 'owner_snooze', items: targets, until }, principal, { now });
  }

  /**
   * Real Adapter #1: Authenticated Bot Tool Adapter.
   * Binds a fixed host-resolved `{ kind: 'bot', botId, chatId }` principal.
   * @param {{ botId: string, chatId: string }} botIdentity
   */
  function createBotItemAdapter(botIdentity) {
    const bound = validatePrincipal({ kind: 'bot', botId: botIdentity?.botId, chatId: botIdentity?.chatId });
    return {
      principal: bound,
      apply: (/** @type {any} */ command, /** @type {any} */ opts) => applyItemCommand(command, bound, opts),
      submitForReviewAsync: (/** @type {any} */ command, /** @type {any} */ opts) => reviewOps.submitForReviewAsync(applyItemCommand, command, bound, opts),
    };
  }

  /**
   * Real Adapter #2: Authenticated Trusted Host/Owner Adapter.
   * Binds a fixed host-authenticated `{ kind: 'owner' | 'host', ... }` principal.
   * @param {any} hostIdentity
   */
  function createHostItemAdapter(hostIdentity) {
    const bound = validatePrincipal(hostIdentity);
    if (!bound.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Host adapter requires an owner or host principal');
    }
    return {
      principal: bound,
      apply: (/** @type {any} */ command, /** @type {any} */ opts) => applyItemCommand(command, bound, opts),
      submitForReviewAsync: (/** @type {any} */ command, /** @type {any} */ opts) => reviewOps.submitForReviewAsync(applyItemCommand, command, bound, opts),
      publishReviewWithGit: (/** @type {any} */ params) => reviewOps.publishReviewWithGit(applyItemCommand, params, bound),
    };
  }

  return {
    ...queries,
    links,
    viewRows,
    listView,
    get isReadOnly() { return isDatabaseReadOnly(db); },
    onItemClosed,
    applyItemCommand,
    submitForReviewAsync: (/** @type {any} */ command, /** @type {any} */ principal, /** @type {any} */ opts) => reviewOps.submitForReviewAsync(applyItemCommand, command, principal, opts),
    createBotItemAdapter,
    createHostItemAdapter,
    publishReviewWithGit: (/** @type {any} */ params, /** @type {any} */ principal) => reviewOps.publishReviewWithGit(applyItemCommand, params, principal),
    getReview: reviewOps.getReview,
    getActiveReview: reviewOps.getActiveReview,
    listReviews: reviewOps.listReviews,
    listDependencies,
    listJournalOutbox,
    add,
    set,
    comment,
    close,
    reassignItem: reassignOps.reassignItem,
    sweepWaitingCheckBacks: reassignOps.sweepWaitingCheckBacks,
    rehomeChatItems: reassignOps.rehomeChatItems,
    link,
    linkStartedWorker,
    recordWorkerReceipt,
    ownerComment,
    ownerStatus,
    ownerSnooze,
    markMailSent,
  };
}
