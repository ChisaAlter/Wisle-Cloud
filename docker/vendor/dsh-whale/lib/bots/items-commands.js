/**
 * Single write source of truth (`applyItemCommand(command, principal)`) for Bot Work Items.
 * Enforces zero-trust principal authentication (never trusts payload `actor`/`botId`/`force`),
 * idempotent command receipts (`bot_item_command_receipts`), DAG cycle detection,
 * two-phase publish reviews, and same-transaction `bot_journal_outbox` writes.
 */
import { holdCandidate } from './review-delivery.js';
import { getDatabaseBootMeta, withTransaction } from './db.js';
import {
  applyStatusAndQuestion,
  assertBotItemAttach,
  assertCanBotComment,
  assertCanBotWrite,
  canonicalArgsDigest,
  collectFieldEdits,
  createTxContext,
  endSnooze,
  enqueueJournalOutboxInTx,
  extractWorkerReceiptMeta,
  itemMutableState,
  parseAddParams,
  parseOwnerCommentParams,
  shouldRefreshActivity,
  validateSetArgs,
} from './items-helpers.js';
import { addDependencyInTx } from './items-reviews.js';
import { claimReviewVerdictInTx, recordReviewVerdictInTx } from './review-verdict-gate.js';
import {
  BotItemError,
  ITEM_LIMITS,
  formatAskAsText,
  formatEventId,
  isClosedStatus,
  mapEventRow,
  normalizeAttachmentList,
  normalizeLinkMeta,
  normalizeOptionalText,
  parseEventId,
  requireString,
  shouldQueueMail,
  validateLinks,
  validatePrincipal,
  validateStatus,
} from './items-validation.js';

const OWNER_COMMENT_DEDUP_WINDOW_MS = 60_000;
const DEFAULT_LEASE_MS = 30 * 60_000;

/**
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   assertWritable: () => void,
 *   requireItem: (uid: string) => any,
 *   persistItemMeta: (item: any, fields: any, tx: any, now: number) => void,
 *   insertItemLinks: (uid: string, links: any[], eventId: number) => any[],
 *   lookupDispatchOwner: (dispatchRef: string) => string | null,
 *   assertNoOpenBlocking: (item: any, now: number, opts?: { force?: boolean, reason?: string | null }) => void,
 *   notifyItemClosed: (item: any, event: any) => void,
 *   reviewOps: any,
 *   stmts: Record<string, any>,
 * }} deps
 */
export function createItemCommandProcessor(deps) {
  const {
    db,
    assertWritable,
    requireItem,
    persistItemMeta,
    insertItemLinks,
    lookupDispatchOwner,
    assertNoOpenBlocking,
    notifyItemClosed,
    reviewOps,
    stmts,
  } = deps;

  /** @param {any} rowData @param {any} parsed */
  function matchesOwnerCommentPayload(rowData, parsed) {
    if ((rowData?.text ?? null) !== (parsed.text ?? null)) return false;
    if (Boolean(rowData?.plain) !== parsed.plain) return false;
    if ((rowData?.askedInConversation ?? null) !== (parsed.askedInConversation ?? null)) return false;
    if (JSON.stringify(rowData?.images ?? []) !== JSON.stringify(parsed.images)) return false;
    return JSON.stringify(rowData?.files ?? []) === JSON.stringify(parsed.files);
  }

  /** @param {any} rowData @param {any} item @param {any} parsed */
  function matchesDedupQuestionContext(rowData, item, parsed) {
    if (parsed.expectedQuestionId !== null) {
      return rowData?.answers === formatEventId(parsed.expectedQuestionId);
    }
    if (parsed.plain) return Boolean(rowData?.plain);
    if (item.status === 'needs_you') {
      return item.questionEvent ? rowData?.answers === formatEventId(item.questionEvent) : false;
    }
    return true;
  }

  /** @param {any} item @param {any} parsed @param {number} now */
  function findDuplicateOwnerComment(item, parsed, now) {
    if (parsed.requestId) {
      const dup = stmts.selectRequestIdDup.get(item.uid, parsed.requestId);
      if (dup) return mapEventRow(dup);
    }
    const supersededByNewQuestion = item.status === 'needs_you'
      && item.questionEvent !== null
      && item.questionEvent !== parsed.expectedQuestionId;
    if (parsed.expectedQuestionId !== null && !supersededByNewQuestion && item.status !== 'needs_you') {
      const dupAns = stmts.selectAnsweredQuestionDupStmt.get(item.uid, formatEventId(parsed.expectedQuestionId));
      if (dupAns) {
        const data = JSON.parse(String(dupAns.data));
        if (matchesOwnerCommentPayload(data, parsed) || (now - Number(dupAns.created_at) <= OWNER_COMMENT_DEDUP_WINDOW_MS)) {
          return mapEventRow(dupAns);
        }
      }
    }
    const recentRows = stmts.selectRecentOwnerCommentsStmt.all(item.uid, now - OWNER_COMMENT_DEDUP_WINDOW_MS, now);
    for (const row of recentRows) {
      const data = JSON.parse(String(row.data));
      if (!matchesOwnerCommentPayload(data, parsed)) continue;
      if (matchesDedupQuestionContext(data, item, parsed)) return mapEventRow(row);
    }
    return null;
  }

  /** @param {any} item @param {{ plain: boolean, expectedQuestionId: number | null }} parsed */
  function resolveOwnerAnswerRef(item, parsed) {
    if (parsed.plain) return { answersRef: null, resolvesNeedsYou: false };
    if (parsed.expectedQuestionId !== null) {
      if (item.status !== 'needs_you' || item.questionEvent !== parsed.expectedQuestionId) {
        throw new BotItemError(
          'item_changed',
          `Item ${item.uid} question has changed or is no longer open`,
          {
            uid: item.uid,
            expectedQuestionEventId: formatEventId(parsed.expectedQuestionId),
            currentQuestionEventId: item.questionEventId,
            status: item.status,
          },
        );
      }
      return { answersRef: formatEventId(item.questionEvent), resolvesNeedsYou: true };
    }
    if (item.status === 'needs_you') {
      if (!item.questionEvent) return { answersRef: null, resolvesNeedsYou: true };
      const qRow = stmts.selectEventById.get(item.questionEvent);
      const qActorKind = qRow ? JSON.parse(String(qRow.actor))?.kind : null;
      if (qActorKind && qActorKind !== 'owner') {
        return { answersRef: formatEventId(item.questionEvent), resolvesNeedsYou: true };
      }
    }
    return { answersRef: null, resolvesNeedsYou: false };
  }

  /** @param {any} item @param {any} actor */
  function assertBotNotOwnerCanceled(item, actor) {
    if (actor.kind !== 'bot' || item.status !== 'canceled') return;
    const lastStatus = stmts.selectLastStatusEvent.get(item.uid);
    if (lastStatus && JSON.parse(String(lastStatus.actor))?.kind === 'owner') {
      throw new BotItemError(
        'item_closed',
        'This item was canceled by the owner. Comment to ask before reopening it.',
        { uid: item.uid, canceledBy: 'owner' },
      );
    }
  }

  /** @param {any} p @param {any} tx @param {any} principal @param {string | null} mail @param {number} now */
  function appendInitialQuestion(p, tx, principal, mail, now) {
    if (p.status !== 'needs_you') return null;
    if (!p.commentText && !p.ask && p.images.length === 0 && p.files.length === 0) return null;
    const text = p.commentText ?? (p.ask ? formatAskAsText(/** @type {any} */ (p.ask)) : null);
    const qData = {
      ...(text ? { text } : {}),
      ...(p.ask ? { ask: p.ask } : {}),
      ...(p.images.length ? { images: p.images } : {}),
      ...(p.files.length ? { files: p.files } : {}),
    };
    return tx.append('commented', principal.actor, qData, mail, now).id;
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execCreateInTx(command, principal, now) {
    const p = parseAddParams(command, now);
    const originNodeId = getDatabaseBootMeta(db).localNodeId ?? '';
    const number = Number(stmts.selectNextNumber.get()?.next ?? 1);
    const mail = shouldQueueMail({ chatId: p.chatId, ownerBotId: p.ownerBotId }, principal.actor) ? 'owed' : null;
    if (p.parentUid) {
      const parent = requireItem(p.parentUid);
      if (parent.nodeKind !== 'group' || parent.parentUid !== null) {
        throw new BotItemError('invalid_argument', 'parentUid must reference a top-level group item');
      }
    }
    db.prepare(`
      INSERT INTO bot_items (
        uid, number, owner_bot_id, chat_id, source, made_by, title, description, done_means,
        status, question_event, close_note, version, last_event_id, last_activity_at,
        created_at, updated_at, closed_at, others_last_event_id, snoozed_until,
        wait_note, wait_until, wait_checked_at, assignee_kind,
        node_kind, parent_uid, offered_session_id, executor_ref, execution_fence,
        lease_until, lease_boot_epoch, accepted_review_uid, legacy_done, origin_node_id, sync_meta
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, 0, ?, ?, ?, NULL, 0, NULL, ?, ?, NULL, ?, ?, ?, ?, NULL, 0, NULL, NULL, NULL, 0, ?, ?)
    `).run(
      p.uid, number, p.ownerBotId, p.chatId, JSON.stringify(p.source),
      p.madeBy ? JSON.stringify(p.madeBy) : null,
      p.title, p.description, p.doneMeans, p.status, now, now, now,
      p.waitNote, p.waitUntil, p.assigneeKind, p.nodeKind, p.parentUid, p.offeredSessionId,
      originNodeId, p.syncMeta ? JSON.stringify(p.syncMeta) : null,
    );
    const createdItem = requireItem(p.uid);
    for (const prereqUid of p.prerequisites) addDependencyInTx(db, createdItem, requireItem(prereqUid), now);
    const tx = createTxContext(db, p.uid);
    const madeEv = tx.append('made', principal.actor, { title: p.title, status: p.status, nodeKind: p.nodeKind }, mail, now);
    const questionEvent = appendInitialQuestion(p, tx, principal, mail, now);
    if (p.validLinks.length > 0) {
      const added = insertItemLinks(p.uid, p.validLinks, madeEv.id);
      if (added.length > 0) tx.append('linked', principal.actor, { links: added }, mail, now);
    }
    persistItemMeta(createdItem, { ...itemMutableState(createdItem), questionEvent, lastActivityAt: now }, tx, now);
    return { item: requireItem(p.uid), events: tx.events, closeEvents: [] };
  }

  /** @param {any} item @param {any} parsed @param {number} now */
  function releaseActiveReviewOnStatusLeaveInTx(item, parsed, now) {
    if (!parsed.hasStatus || item.status !== 'review' || parsed.status === 'review') return null;
    const activeReview = reviewOps.getActiveReview(item.uid);
    if (!activeReview) return null;
    if (activeReview.phase === 'publishing') {
      throw new BotItemError(
        'publish_conflict',
        `Item ${item.uid} has an active publishing review (${activeReview.reviewUid})`,
      );
    }
    db.prepare(`
      UPDATE bot_item_reviews
      SET phase = 'rejected', updated_at = ?
      WHERE review_uid = ? AND phase IN ('pending', 'verifying', 'approved')
    `).run(now, activeReview.reviewUid);
    return activeReview;
  }

  /** @param {string} uid @param {any} command @param {any} principal @param {number} now */
  function execUpdateInTx(uid, command, principal, now) {
    const parsed = validateSetArgs(command ?? {}, { isOwner: principal.isOwner });
    const item = requireItem(uid);
    assertCanBotWrite(principal.actor, item);
    if (isClosedStatus(item.status)) {
      assertBotNotOwnerCanceled(item, principal.actor);
      throw new BotItemError('item_closed', `Item ${item.uid} is closed and terminal status is immutable`);
    }
    if (parsed.hasStatus && parsed.status === 'done') {
      if (item.nodeKind === 'task') {
        if (principal.isBot) {
          throw new BotItemError(
            'review_required',
            'Bots cannot mark leaf tasks done directly; use submit_for_review instead.',
          );
        }
        throw new BotItemError(
          'review_required',
          'Leaf tasks require a settled review (settle_publish or owner_accept) before entering done.',
        );
      }
      assertNoOpenBlocking(item, now, parsed.force ? { force: true, reason: parsed.reason } : {});
    }
    if (parsed.hasStatus && parsed.status === 'review') {
      throw new BotItemError('invalid_argument', 'Use submit_for_review to move an item into review');
    }
    const releasedReview = releaseActiveReviewOnStatusLeaveInTx(item, parsed, now);

    const mail = shouldQueueMail(item, principal.actor) ? 'owed' : null;
    const tx = createTxContext(db, item.uid);
    const next = itemMutableState(item);
    const edits = collectFieldEdits(command ?? {}, next);
    if (Object.keys(edits).length > 0) {
      tx.append('edited', principal.actor, edits, mail, now);
      if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
    }
    const closeEvent = applyStatusAndQuestion(item, parsed, next, tx, principal.actor, mail, now);
    if (tx.versionDelta > 0) {
      persistItemMeta(item, next, tx, now);
    }
    if (isClosedStatus(next.status)) {
      stmts.markItemOwedMailSentStmt.run(item.uid);
      for (const ev of tx.events) {
        if (ev.mail === 'owed') ev.mail = 'sent';
      }
      const nextVersion = item.version + tx.versionDelta;
      enqueueJournalOutboxInTx(db, item, next, nextVersion, now);
    }
    const updatedItem = requireItem(item.uid);
    return {
      item: updatedItem,
      events: tx.events,
      closeEvents: closeEvent ? [{ item: updatedItem, event: closeEvent }] : [],
      ...(releasedReview ? { _releasedReviews: [releasedReview] } : {}),
    };
  }

  /** @param {any} command */
  function parseCommentArgs(command) {
    const images = normalizeAttachmentList(command.images, 'images', 20);
    const files = normalizeAttachmentList(command.files, 'files', 10);
    const validAsk = command.ask ? validateSetArgs({ status: 'needs_you', ask: command.ask }).ask : null;
    const text = normalizeOptionalText(command.text, 'text', ITEM_LIMITS.text)
      ?? (validAsk ? formatAskAsText(/** @type {any} */ (validAsk)) : null);
    if (!text && images.length === 0 && files.length === 0) {
      throw new BotItemError('invalid_argument', 'Comment requires text, ask, images, or files');
    }
    const rawReqId = command.commentRequestId ?? command.requestId;
    const requestId = rawReqId ? requireString(rawReqId, 'requestId', 128) : null;
    return { uid: command.uid ?? command.id, images, files, validAsk, text, requestId };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execCommentInTx(command, principal, now) {
    const { uid, images, files, validAsk, text, requestId } = parseCommentArgs(command);
    const item = requireItem(uid);
    assertCanBotComment(principal.actor, item, { hasAsk: Boolean(validAsk) });
    if (validAsk && item.status !== 'needs_you') {
      throw new BotItemError('invalid_argument', 'ask comment requires item status to be needs_you');
    }
    if (requestId) {
      const dup = stmts.selectRequestIdDup.get(item.uid, requestId);
      if (dup) return { item, event: mapEventRow(dup), deduplicated: true, closeEvents: [] };
    }
    const mail = !isClosedStatus(item.status) && shouldQueueMail(item, principal.actor) ? 'owed' : null;
    const tx = createTxContext(db, item.uid);
    const next = {
      ...itemMutableState(item),
      ...(shouldRefreshActivity(principal.actor) ? { lastActivityAt: now } : {}),
    };
    if (validAsk) endSnooze(next, tx, principal.actor, now, 'new_question');
    const data = {
      ...(text ? { text } : {}),
      ...(images.length ? { images } : {}),
      ...(files.length ? { files } : {}),
      ...(validAsk ? { ask: validAsk } : {}),
      ...(requestId ? { requestId } : {}),
      ...extractWorkerReceiptMeta(command),
    };
    const ev = tx.append('commented', principal.actor, data, mail, now);
    if (validAsk) next.questionEvent = ev.id;
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), event: ev, deduplicated: false, closeEvents: [] };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execOwnerCommentInTx(command, principal, now) {
    if (!principal.isOwner) {
      throw new BotItemError('invalid_argument', 'ownerComment requires an owner actor');
    }
    const parsed = parseOwnerCommentParams(command);
    const item = requireItem(command.uid ?? command.id);
    const dupEvent = findDuplicateOwnerComment(item, parsed, now);
    if (dupEvent) {
      return { item, event: dupEvent, events: [dupEvent], deduplicated: true, closeEvents: [] };
    }
    const { answersRef, resolvesNeedsYou } = resolveOwnerAnswerRef(item, parsed);
    const mail = isClosedStatus(item.status) ? null : 'owed';
    const tx = createTxContext(db, item.uid);
    const commentData = {
      ...(parsed.text ? { text: parsed.text } : {}),
      ...(parsed.images.length ? { images: parsed.images } : {}),
      ...(parsed.files.length ? { files: parsed.files } : {}),
      ...(parsed.requestId ? { requestId: parsed.requestId } : {}),
      ...(answersRef ? { answers: answersRef } : {}),
      ...(parsed.plain ? { plain: true } : {}),
      ...(parsed.askedInConversation ? { askedInConversation: parsed.askedInConversation } : {}),
    };
    const ev = tx.append('commented', principal.actor, commentData, mail, now);
    const next = {
      ...itemMutableState(item),
      ...(shouldRefreshActivity(principal.actor) ? { lastActivityAt: now } : {}),
    };
    if (resolvesNeedsYou) {
      next.status = 'planned';
      next.questionEvent = null;
      endSnooze(next, tx, principal.actor, now, 'answer');
      tx.append('status', principal.actor, { from: 'needs_you', to: 'planned', cause: 'answer' }, mail, now);
    } else {
      endSnooze(next, tx, principal.actor, now, 'comment');
    }
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), event: ev, events: tx.events, deduplicated: false, closeEvents: [] };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execOwnerStatusInTx(command, principal, now) {
    if (!principal.isOwner) {
      throw new BotItemError('invalid_argument', 'ownerStatus requires an owner actor');
    }
    const uids = Array.isArray(command.uids) ? command.uids : (command.uid ? [command.uid] : []);
    if (uids.length === 0) throw new BotItemError('invalid_argument', 'At least one item uid is required');
    const status = validateStatus(command.status);
    const force = command.force === true;
    const updated = [];
    const skipped = [];
    const closeEvents = [];
    const releasedReviews = [];
    for (const uid of uids) {
      const current = requireItem(uid);
      if (current.status === status) {
        skipped.push(current.uid);
        continue;
      }
      const res = status === 'done' && current.nodeKind === 'task'
        ? reviewOps.ownerAcceptInTx({
          uid: current.uid,
          note: command.note,
          ...(force ? { force: true } : {}),
          ...(command.reason !== undefined ? { reason: command.reason } : {}),
        }, principal, now)
        : execUpdateInTx(current.uid, {
          status,
          reason: command.reason,
          note: command.note,
          ...(force ? { force: true } : {}),
        }, principal, now);
      updated.push(res.item);
      if (res.closeEvent) closeEvents.push({ item: res.item, event: res.closeEvent });
      if (Array.isArray(res.closeEvents)) closeEvents.push(...res.closeEvents);
      if (Array.isArray(res._releasedReviews)) releasedReviews.push(...res._releasedReviews);
    }
    return {
      updated,
      skipped,
      closeEvents,
      ...(releasedReviews.length ? { _releasedReviews: releasedReviews } : {}),
    };
  }

  /** @param {any} target @param {number | null} until @param {any} principal @param {number} now */
  function applyOwnerSnoozeTarget(target, until, principal, now) {
    const uid = typeof target === 'string' ? target : target?.uid;
    const item = requireItem(uid);
    if (isClosedStatus(item.status)) {
      throw new BotItemError('item_closed', `Cannot snooze closed item ${item.uid}`, { uid: item.uid });
    }
    const seenRef = typeof target === 'object' ? target?.othersLastEventId : null;
    if (until !== null && seenRef != null) {
      const seenId = parseEventId(seenRef);
      if (stmts.checkSnoozeConflictStmt.get(item.uid, seenId)) {
        throw new BotItemError('item_changed', `Item ${item.uid} status changed after ${formatEventId(seenId)}`, {
          uid: item.uid, othersLastEventId: item.othersLastEventId,
        });
      }
    }
    const tx = createTxContext(db, item.uid);
    if (until === null && item.snoozedUntil !== null) {
      tx.append('unsnoozed', principal.actor, {
        previousUntil: item.snoozedUntil,
        ...(item.snoozedUntil > now ? { early: true } : {}),
      }, null, now);
    } else if (until !== null) {
      tx.append('snoozed', principal.actor, { until }, null, now);
    }
    if (tx.versionDelta > 0) persistItemMeta(item, { ...itemMutableState(item), snoozedUntil: until }, tx, now);
    return { item: requireItem(item.uid), events: tx.events };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execOwnerSnoozeInTx(command, principal, now) {
    if (!principal.isOwner) throw new BotItemError('invalid_argument', 'ownerSnooze requires an owner actor');
    const targets = command.items;
    const until = command.until ?? null;
    if (!Array.isArray(targets) || targets.length === 0) {
      throw new BotItemError('invalid_argument', 'ownerSnooze requires a non-empty items array');
    }
    if (until !== null && (!Number.isInteger(until) || until <= now || until > now + ITEM_LIMITS.maxSnoozeMs)) {
      throw new BotItemError('invalid_argument', 'Snooze until must be between now and 366 days ahead');
    }
    const updatedItems = [];
    const allEvents = [];
    for (const target of targets) {
      const out = applyOwnerSnoozeTarget(target, until, principal, now);
      updatedItems.push(out.item);
      allEvents.push(...out.events);
    }
    return { items: updatedItems, events: allEvents, closeEvents: [] };
  }

  /** @param {any} command @param {any} principal @param {number} now @param {any} options */
  function execLinkInTx(command, principal, now, options) {
    const validLinks = validateLinks(command.links);
    if (validLinks.length === 0) {
      throw new BotItemError('invalid_argument', 'At least one link is required');
    }
    const isDispatchOwnedBy = typeof options?.isDispatchOwnedBy === 'function'
      ? options.isDispatchOwnedBy
      : (/** @type {string} */ dispatchRef, /** @type {string} */ botId) => lookupDispatchOwner(dispatchRef) === botId;

    const item = requireItem(command.uid ?? command.id);
    assertBotItemAttach(principal.actor, item, validLinks, { isDispatchOwnedBy });
    const mail = !isClosedStatus(item.status) && shouldQueueMail(item, principal.actor) ? 'owed' : null;
    const tx = createTxContext(db, item.uid);
    const added = insertItemLinks(item.uid, validLinks, item.lastEventId + 1);
    const updateMetaStmt = db.prepare('UPDATE bot_item_links SET meta = ? WHERE item_uid = ? AND kind = ? AND ref = ?');
    for (const entry of validLinks) {
      if (entry.meta !== undefined && entry.meta !== null) {
        updateMetaStmt.run(JSON.stringify(entry.meta), item.uid, entry.kind, entry.ref);
      }
    }
    if (added.length === 0) return { item: requireItem(item.uid), added: [], event: null, closeEvents: [] };
    const ev = tx.append('linked', principal.actor, { links: added }, mail, now);
    const updateLinkEv = db.prepare('UPDATE bot_item_links SET added_event = ? WHERE item_uid = ? AND kind = ? AND ref = ?');
    for (const entry of added) updateLinkEv.run(ev.id, item.uid, entry.kind, entry.ref);
    persistItemMeta(item, {
      ...itemMutableState(item),
      ...(shouldRefreshActivity(principal.actor) ? { lastActivityAt: now } : {}),
    }, tx, now);
    return { item: requireItem(item.uid), added, event: ev, closeEvents: [] };
  }

  /** @param {ReturnType<typeof itemMutableState>} next @param {any} command @param {string} ref @param {number} now */
  function assignWorkLease(next, command, ref, now) {
    const leaseMs = Number.isFinite(command.leaseMs) && command.leaseMs > 0 ? command.leaseMs : DEFAULT_LEASE_MS;
    next.status = 'working';
    next.questionEvent = null;
    next.executorRef = ref;
    next.executionFence += 1;
    next.leaseBootEpoch = command.leaseBootEpoch ?? getDatabaseBootMeta(db).bootEpoch ?? 'boot-unknown';
    next.leaseUntil = now + leaseMs;
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execStartWorkLeaseInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only trusted host or owner principal may start a work lease');
    }
    const ref = requireString(command.dispatchRef, 'dispatchRef', 512);
    const item = requireItem(command.uid ?? command.id);
    if (isClosedStatus(item.status)) {
      throw new BotItemError('item_closed', `Cannot link started worker to closed item ${item.uid}`, {
        uid: item.uid, dispatchRef: ref,
      });
    }
    const resolvedStarterBotId = command.starterBotId
      ? String(command.starterBotId)
      : (lookupDispatchOwner(ref) ?? item.ownerBotId);
    const isOwnerBot = resolvedStarterBotId === item.ownerBotId;
    const chatId = command.chatId ?? null;
    const mail = (!isOwnerBot || (chatId && chatId !== item.chatId)) ? 'owed' : null;
    const tx = createTxContext(db, item.uid);
    const added = insertItemLinks(item.uid, [{ kind: 'dispatch', ref }], item.lastEventId + 1);
    let linked = false;
    if (added.length > 0) {
      linked = true;
      const ev = tx.append('linked', principal.actor, { links: added }, mail, now);
      db.prepare('UPDATE bot_item_links SET added_event = ? WHERE item_uid = ? AND kind = ? AND ref = ?')
        .run(ev.id, item.uid, 'dispatch', ref);
    }
    const next = itemMutableState(item);
    let statusChanged = false;
    const unleased = item.status === 'working' && !item.executorRef;
    if (isOwnerBot && (item.status === 'planned' || item.status === 'needs_you' || unleased)) {
      statusChanged = !unleased;
      assignWorkLease(next, command, ref, now);
      endSnooze(next, tx, principal.actor, now, 'worker_started');
      tx.append(statusChanged ? 'status' : 'edited', principal.actor, {
        ...(statusChanged ? { from: item.status, to: 'working' } : {}),
        cause: 'worker_started',
        executorRef: ref,
        executionFence: next.executionFence,
        leaseBootEpoch: next.leaseBootEpoch,
      }, mail, now);
    }
    if (tx.versionDelta > 0) persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), linked, statusChanged, events: tx.events, closeEvents: [] };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execReleaseWorkLeaseInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only trusted host or owner principal may release a work lease');
    }
    const item = requireItem(command.uid ?? command.id);
    const executorRef = requireString(command.executorRef, 'executorRef', 512);
    const executionFence = Number(command.executionFence);
    const leaseBootEpoch = requireString(command.leaseBootEpoch, 'leaseBootEpoch', 256);
    if (
      item.executorRef !== executorRef
      || Number(item.executionFence) !== executionFence
      || item.leaseBootEpoch !== leaseBootEpoch
    ) {
      throw new BotItemError('invalid_lease', 'Work lease quadruple mismatch; refusing stale lease release', {
        uid: item.uid,
        expected: { executorRef, executionFence, leaseBootEpoch },
        actual: {
          executorRef: item.executorRef,
          executionFence: item.executionFence,
          leaseBootEpoch: item.leaseBootEpoch,
        },
      });
    }
    const tx = createTxContext(db, item.uid);
    const next = itemMutableState(item);
    next.executorRef = null;
    next.leaseUntil = null;
    next.leaseBootEpoch = null;
    const nextStatus = command.nextStatus ? validateStatus(command.nextStatus) : 'planned';
    if (item.status === 'working' && !isClosedStatus(nextStatus) && nextStatus !== 'working') {
      tx.append('status', principal.actor, {
        from: 'working',
        to: nextStatus,
        cause: 'lease_released',
        executorRef,
        executionFence,
      }, null, now);
      next.status = nextStatus;
    } else {
      tx.append('edited', principal.actor, { leaseReleased: true, executorRef, executionFence }, null, now);
    }
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), events: tx.events, closeEvents: [] };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function execRecordWorkerReceiptInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only trusted host or owner principal may record worker receipt');
    }
    const meta = extractWorkerReceiptMeta(command);
    if (!meta.dispatchId) throw new BotItemError('invalid_argument', 'dispatchId is required for recordWorkerReceipt');
    const text = normalizeOptionalText(command.text ?? command.comment, 'text', ITEM_LIMITS.text)
      ?? `Worker settled (${meta.dispatchId}).`;
    const nextStatus = command.status ? validateStatus(command.status) : null;
    if (nextStatus === 'done') {
      throw new BotItemError('review_required', 'Worker receipt cannot directly mark an item done');
    }
    const receiptReqId = command.receiptRequestId
      ? requireString(command.receiptRequestId, 'requestId', 128)
      : `worker-settled:${meta.dispatchId}:e${meta.attemptEpoch ?? 1}`;

    const item = requireItem(command.uid ?? command.id);
    const dup = stmts.selectRequestIdDup.get(item.uid, receiptReqId);
    if (dup) return { item, events: [mapEventRow(dup)], deduplicated: true, closeEvents: [] };
    // A result already returned to the owning chat must not also wake it by item mail.
    const deliveredByExecution = command.deliverySessionId && item.chatId === command.deliverySessionId;
    const mail = isClosedStatus(item.status) || deliveredByExecution ? null : 'owed';
    const tx = createTxContext(db, item.uid);
    const next = { ...itemMutableState(item), lastActivityAt: now };
    if (item.executorRef === meta.dispatchId) {
      next.leaseUntil = null;
    }
    if (nextStatus && nextStatus !== item.status && !isClosedStatus(item.status)) {
      next.status = nextStatus;
      if (nextStatus !== 'needs_you') next.questionEvent = null;
      tx.append('status', principal.actor, {
        from: item.status,
        to: nextStatus,
        cause: 'worker_settled',
        dispatchId: meta.dispatchId,
      }, mail, now);
    }
    const ev = tx.append('commented', principal.actor, { text, requestId: receiptReqId, ...meta }, mail, now);
    if (nextStatus === 'needs_you') next.questionEvent = ev.id;
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), events: tx.events, deduplicated: false, closeEvents: [] };
  }

  /** @param {any} res */
  const wrapCloseEvent = (res) => ({ ...res, closeEvents: res.closeEvent ? [{ item: res.item, event: res.closeEvent }] : [] });

  /** @type {Record<string, (c: any, p: any, n: number, o: any) => any>} */
  const commandHandlers = {
    create: (c, p, n) => execCreateInTx(c, p, n),
    update: (c, p, n) => execUpdateInTx(c.uid ?? c.id, c, p, n),
    cancel: (c, p, n) => execUpdateInTx(c.uid ?? c.id, { status: 'canceled', reason: c.reason, note: c.note }, p, n),
    comment: (c, p, n) => execCommentInTx(c, p, n),
    owner_comment: (c, p, n) => execOwnerCommentInTx(c, p, n),
    owner_status: (c, p, n) => execOwnerStatusInTx(c, p, n),
    owner_snooze: (c, p, n) => execOwnerSnoozeInTx(c, p, n),
    link: (c, p, n, o) => execLinkInTx(c, p, n, o),
    link_meta_update: (c, p) => {
      const item = requireItem(c.uid ?? c.id);
      assertCanBotWrite(p.actor, item);
      const meta = normalizeLinkMeta(c.meta);
      const info = db.prepare('UPDATE bot_item_links SET meta = ? WHERE item_uid = ? AND kind = ? AND ref = ?')
        .run(meta ? JSON.stringify(meta) : null, item.uid, requireString(c.kind, 'kind', 32), requireString(c.ref, 'ref', 2000));
      return { item, updated: Number(info.changes ?? 0) > 0, closeEvents: [] };
    },
    start_work_lease: (c, p, n) => execStartWorkLeaseInTx(c, p, n),
    release_work_lease: (c, p, n) => execReleaseWorkLeaseInTx(c, p, n),
    record_worker_receipt: (c, p, n) => execRecordWorkerReceiptInTx(c, p, n),
    add_dependency: (c, p, n) => {
      const item = requireItem(c.uid ?? c.id);
      assertCanBotWrite(p.actor, item);
      const prereq = requireItem(c.prerequisiteUid);
      return { item, prerequisiteUid: prereq.uid, added: addDependencyInTx(db, item, prereq, n), closeEvents: [] };
    },
    remove_dependency: (c, p) => {
      const item = requireItem(c.uid ?? c.id);
      assertCanBotWrite(p.actor, item);
      const info = db.prepare('DELETE FROM bot_item_dependencies WHERE item_uid = ? AND prerequisite_uid = ?')
        .run(item.uid, String(c.prerequisiteUid ?? ''));
      return { item, removed: Number(info.changes ?? 0) > 0, closeEvents: [] };
    },
    submit_for_review: (c, p, n, o) => ({ ...reviewOps.submitForReviewInTx(c, p, n, o), closeEvents: [] }),
    approve_review: (c, p, n) => ({ ...reviewOps.approveReviewInTx(c, p, n), closeEvents: [] }),
    begin_publish: (c, p, n) => ({ ...reviewOps.beginPublishInTx(c, p, n), closeEvents: [] }),
    reject_review: (c, p, n) => ({ ...reviewOps.rejectReviewInTx(c, p, n), closeEvents: [] }),
    settle_publish: (c, p, n) => wrapCloseEvent(reviewOps.settlePublishInTx(c, p, n)),
    owner_accept: (c, p, n) => wrapCloseEvent(reviewOps.ownerAcceptInTx(c, p, n)),
    record_review_verdict: (c, p, n) => recordReviewVerdictInTx(db, { requireItem, getReview: reviewOps.getReview, getActiveReview: reviewOps.getActiveReview, persistItemMeta }, c, p, n),
    claim_review_verdict: (c, p, n) => claimReviewVerdictInTx(db, { requireItem, getReview: reviewOps.getReview, getActiveReview: reviewOps.getActiveReview, persistItemMeta }, c, p, n),
  };

  /** @param {any} command @param {any} principal @param {number} now @param {any} options */
  function dispatchCommandInTx(command, principal, now, options) {
    const handler = Object.hasOwn(commandHandlers, command.type) ? commandHandlers[command.type] : null;
    if (!handler) throw new BotItemError('invalid_argument', `Unknown item command type: ${String(command.type)}`);
    return handler(command, principal, now, options);
  }

  /** @param {any} released @param {any} options */
  function releaseSupersededReview(released, options) {
    if (!released?.frozenHeadOid) return;
    if (options?._skipSyncHold && typeof options._onReleasedReview === 'function') {
      options._onReleasedReview(released);
      return;
    }
    try { holdCandidate(released, false); }
    catch (error) { console.warn('[dsh-whale] Could not release completed review ref', error); }
  }

  /**
   * Single write source of truth for all Work Item mutations.
   * @param {Record<string, any>} command
   * @param {any} principal Host-authenticated principal (never read from `command`).
   * @param {{
   *   now?: number,
   *   isDispatchOwnedBy?: (dispatchRef: string, botId: string) => boolean,
   *   _prefrozenReview?: any,
   *   _skipSyncHold?: boolean,
   *   _onReleasedReview?: (review: any) => void,
   * }} [options]
   */
  function applyItemCommand(command, principal, options = {}) {
    assertWritable();
    const validPrincipal = validatePrincipal(principal);
    if (!command || typeof command !== 'object' || typeof command.type !== 'string' || !command.type.trim()) {
      throw new BotItemError('invalid_argument', 'command.type is required');
    }
    const now = Number.isFinite(options?.now)
      ? Number(options.now)
      : (Number.isFinite(command.now) ? Number(command.now) : Date.now());
    const idempotencyKey = command.commandRequestId ?? (command.type !== 'comment' && command.type !== 'owner_comment' ? command.requestId : null);
    const cleanReqId = idempotencyKey ? requireString(idempotencyKey, 'requestId', 128) : null;
    const argsDigest = cleanReqId ? canonicalArgsDigest(command) : null;

    const txOutcome = withTransaction(db, () => {
      if (cleanReqId && argsDigest) {
        const existing = stmts.selectReceiptStmt.get(validPrincipal.principalKey, cleanReqId);
        if (existing) {
          if (existing.args_digest !== argsDigest) {
            throw new BotItemError(
              'idempotency_conflict',
              `Command requestId ${cleanReqId} already committed with different arguments`,
              { requestId: cleanReqId },
            );
          }
          return {
            publicResult: { ...JSON.parse(String(existing.result_json)), deduplicated: true },
            closeEvents: [],
          };
        }
      }

      const previous = command.type === 'submit_for_review' ? reviewOps.getActiveReview(command.uid ?? command.id) : null;
      const raw = dispatchCommandInTx(command, validPrincipal, now, options);
      const { closeEvents = [], closeEvent: _ce, _releasedReviews = [], ...publicResult } = raw;
      if (cleanReqId && argsDigest) {
        stmts.insertReceiptStmt.run(
          validPrincipal.principalKey,
          cleanReqId,
          argsDigest,
          JSON.stringify(publicResult),
          now,
        );
      }
      if (command.type === 'submit_for_review' && !options?._skipSyncHold) holdCandidate(raw.review, true);
      const releasedList = [..._releasedReviews];
      const released = previous || (['rejected', 'settled'].includes(raw.review?.phase) ? raw.review : null);
      if (released) releasedList.push(released);
      return { publicResult, closeEvents, releasedList };
    }, { readOnlyCode: 'items_read_only' });

    for (const rel of txOutcome.releasedList ?? []) releaseSupersededReview(rel, options);
    for (const entry of txOutcome.closeEvents) {
      notifyItemClosed(entry.item, entry.event);
    }
    return txOutcome.publicResult;
  }

  return { applyItemCommand };
}
