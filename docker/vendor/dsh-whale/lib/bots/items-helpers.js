/**
 * Pure state-transition, permission, and payload helpers for `items-store.js`.
 */
import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { promisify } from 'node:util';
import { GIT_HARDENED_ARGS, sanitizeGitEnv } from 'dsh-shared/git-worktree';
import {
  BotItemError,
  CROSS_BOT_ATTACH_LINK_KINDS,
  ITEM_LIMITS,
  formatAskAsText,
  formatEventId,
  isClosedStatus,
  isWorkerSettledActor,
  normalizeAttachmentList,
  normalizeOptionalText,
  parseEventId,
  parseWaitUntil,
  requireString,
  validateAsk,
  validateAssigneeKind,
  validateLinks,
  validateNodeKind,
  validateSource,
  validateStatus,
} from './items-validation.js';

/** @param {unknown} value @returns {string} */
export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/** @param {unknown} value */
export function sha256Digest(value) {
  const input = typeof value === 'string' ? value : canonicalJson(value);
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

/** @param {any} command */
export function canonicalArgsDigest(command) {
  const cleaned = { ...(command && typeof command === 'object' ? command : {}) };
  delete cleaned.actor;
  delete cleaned.principal;
  delete cleaned.approverPrincipal;
  delete cleaned.now;
  return sha256Digest(cleaned);
}

/** @param {{ title?: string | null, description?: string | null, doneMeans?: string | null }} item */
export function computeItemSpecDigest(item) {
  return sha256Digest({
    title: item?.title ?? '',
    description: item?.description ?? null,
    doneMeans: item?.doneMeans ?? null,
  });
}

/**
 * Enqueue a terminal item journal projection row inside the SAME SQLite transaction.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {any} item
 * @param {any} nextFields
 * @param {number} terminalVersion
 * @param {number} now
 */
export function enqueueJournalOutboxInTx(db, item, nextFields, terminalVersion, now) {
  if (!isClosedStatus(nextFields?.status)) return false;
  const linkRows = db.prepare('SELECT kind, ref, meta FROM bot_item_links WHERE item_uid = ? ORDER BY added_event ASC')
    .all(item.uid);
  const links = linkRows.map((row) => {
    let meta = null;
    if (row.meta) {
      try { meta = JSON.parse(String(row.meta)); } catch { meta = null; }
    }
    return { kind: row.kind, ref: row.ref, ...(meta ? { meta } : {}) };
  });
  const ownerBotId = nextFields.ownerBotId ?? item.ownerBotId;
  const eventType = nextFields.status === 'done' ? 'item_done' : 'item_canceled';
  const payload = {
    uid: item.uid,
    number: item.number,
    ownerBotId,
    title: nextFields.title ?? item.title,
    status: nextFields.status,
    closeNote: nextFields.closeNote ?? null,
    closedAt: nextFields.closedAt ?? now,
    version: terminalVersion,
    acceptedReviewUid: nextFields.acceptedReviewUid ?? null,
    links,
  };
  const info = db.prepare(`
    INSERT OR IGNORE INTO bot_journal_outbox (
      bot_id, item_uid, terminal_version, event_type, payload_json, created_at, projected_at
    ) VALUES (?, ?, ?, ?, ?, ?, NULL)
  `).run(ownerBotId, item.uid, terminalVersion, eventType, JSON.stringify(payload), now);
  return Number(info.changes ?? 0) > 0;
}

/** @param {any} actor */
export function isSystemActor(actor) {
  return actor?.kind === 'orca';
}

/** @param {any} actor */
export function shouldRefreshActivity(actor) {
  return !isSystemActor(actor) || isWorkerSettledActor(actor);
}

/** @param {any} params */
export function extractWorkerReceiptMeta(params) {
  const out = /** @type {Record<string, any>} */ ({});
  if (typeof params?.dispatchId === 'string' && params.dispatchId.trim()) out.dispatchId = params.dispatchId.trim();
  if (typeof params?.executionId === 'string' && params.executionId.trim()) out.executionId = params.executionId.trim();
  if (Number.isInteger(params?.attemptEpoch) && params.attemptEpoch > 0) out.attemptEpoch = params.attemptEpoch;
  if (params?.receipt && typeof params.receipt === 'object') out.receipt = params.receipt;
  return out;
}

/** @param {any} actor @param {any} item */
export function assertCanBotWrite(actor, item) {
  if (actor.kind === 'bot' && actor.botId !== item.ownerBotId) {
    throw new BotItemError('not_owner', `Bot ${actor.botId} does not own item ${item.uid}`);
  }
}

/** @param {any} actor @param {any} item @param {{ hasAsk?: boolean }} [opts] */
export function assertCanBotComment(actor, item, { hasAsk = false } = {}) {
  if (actor.kind !== 'bot') return;
  if (actor.botId === item.ownerBotId) return;
  if (!hasAsk && item.madeBy?.botId && item.madeBy.botId === actor.botId) return;
  throw new BotItemError('not_owner', `Bot ${actor.botId} cannot comment on item ${item.uid}`);
}

/**
 * Validate whether `actor` may attach `links` to `item`.
 * - Owner / system / item's owning bot: allowed.
 * - Any other bot: allowed only on OPEN items, for `dispatch` (started by that bot), `pr`, or `url`.
 * @param {any} actor
 * @param {any} item
 * @param {Array<{ kind: string, ref: string }>} links
 * @param {{ isDispatchOwnedBy?: (dispatchRef: string, botId: string) => boolean }} [options]
 */
export function assertBotItemAttach(actor, item, links, options = {}) {
  if (actor.kind !== 'bot' || actor.botId === item.ownerBotId) return;
  if (isClosedStatus(item.status)) {
    throw new BotItemError('item_closed', `Cannot attach links to closed item ${item.uid}`, { uid: item.uid });
  }
  /** @type {readonly string[]} */
  const allowedCrossBotKinds = CROSS_BOT_ATTACH_LINK_KINDS;
  for (const entry of links) {
    if (!allowedCrossBotKinds.includes(entry.kind)) {
      throw new BotItemError(
        'not_owner',
        `Bot ${actor.botId} cannot attach ${entry.kind} links to item ${item.uid} owned by ${item.ownerBotId}`,
        { uid: item.uid, kind: entry.kind },
      );
    }
    if (entry.kind === 'dispatch') {
      const owned = typeof options.isDispatchOwnedBy === 'function'
        ? Boolean(options.isDispatchOwnedBy(entry.ref, actor.botId))
        : false;
      if (!owned) {
        throw new BotItemError(
          'not_owner',
          `Bot ${actor.botId} can only attach dispatches it started (ref: ${entry.ref})`,
          { uid: item.uid, dispatchRef: entry.ref },
        );
      }
    }
  }
}

/**
 * Clear an active snooze on `next`. Records an `unsnoozed` event with `{ early: true }`
 * only when the snooze is ended before its scheduled expiration (`prevUntil > now`).
 * @param {any} next
 * @param {any} tx
 * @param {any} actor
 * @param {number} now
 * @param {string | null} [cause]
 */
export function endSnooze(next, tx, actor, now, cause = null) {
  if (next.snoozedUntil === null || next.snoozedUntil === undefined) return false;
  const prevUntil = next.snoozedUntil;
  next.snoozedUntil = null;
  if (prevUntil > now) {
    tx.append(
      'unsnoozed',
      actor,
      { previousUntil: prevUntil, early: true, ...(cause ? { cause } : {}) },
      null,
      now,
    );
    return true;
  }
  return false;
}

/** @param {any} p @param {string} status */
export function parseAddQuestionAndLinks(p, status) {
  const validLinks = p.links ? validateLinks(p.links) : [];
  const ask = p.ask ? validateAsk(p.ask) : null;
  if (ask && status !== 'needs_you') {
    throw new BotItemError('invalid_argument', 'ask requires status to be needs_you');
  }
  const images = normalizeAttachmentList(p.images, 'images', 20);
  const files = normalizeAttachmentList(p.files, 'files', 10);
  const commentText = p.comment
    ? normalizeOptionalText(p.comment, 'comment', ITEM_LIMITS.text)
    : (ask ? formatAskAsText(/** @type {any} */ (ask)) : null);
  return { validLinks, ask, commentText, images, files };
}

/** @param {any} p */
function parseAddHierarchy(p) {
  const nodeKind = p.nodeKind != null ? validateNodeKind(p.nodeKind) : 'task';
  const parentUid = p.parentUid != null && String(p.parentUid).trim() !== ''
    ? requireString(p.parentUid, 'parentUid', 128)
    : null;
  if (parentUid && nodeKind !== 'task') {
    throw new BotItemError('invalid_argument', 'Only task items may have a parentUid');
  }
  const prerequisites = Array.isArray(p.prerequisites)
    ? [...new Set(p.prerequisites.map((/** @type {any} */ v) => requireString(v, 'prerequisiteUid', 128)))]
    : [];
  if (prerequisites.length > 0 && nodeKind !== 'task') {
    throw new BotItemError('invalid_argument', 'Only task items may have prerequisites');
  }
  return { nodeKind, parentUid, prerequisites };
}

/** @param {any} p @param {string} status @param {number} now */
function parseAddWaitFields(p, status, now) {
  const waitNote = p.waitNote !== undefined ? normalizeOptionalText(p.waitNote, 'waitNote', ITEM_LIMITS.note) : null;
  const parsedWaitUntil = p.waitUntil !== undefined ? parseWaitUntil(p.waitUntil) : null;
  if (status !== 'waiting' && (waitNote !== null || parsedWaitUntil !== null)) {
    throw new BotItemError('invalid_argument', 'waitNote and waitUntil can only be set when status is waiting');
  }
  return { waitNote, waitUntil: status === 'waiting' ? (parsedWaitUntil ?? (now + ITEM_LIMITS.waitDefaultMs)) : null };
}

/** @param {any} params @param {number} [now] */
export function parseAddParams(params, now = Date.now()) {
  const p = params ?? {};
  const status = p.status ? validateStatus(p.status) : 'planned';
  if (isClosedStatus(status) || status === 'review') {
    throw new BotItemError('invalid_argument', 'Cannot create an item directly in a closed or review status');
  }
  const hierarchy = parseAddHierarchy(p);
  const wait = parseAddWaitFields(p, status, now);
  const assigneeKind = p.assigneeKind != null ? validateAssigneeKind(p.assigneeKind) : 'bot';
  const offeredSessionId = p.offeredSessionId !== undefined
    ? normalizeOptionalText(p.offeredSessionId, 'offeredSessionId', 256)
    : null;
  const syncMeta = p.syncMeta && typeof p.syncMeta === 'object' ? p.syncMeta : null;
  const extra = parseAddQuestionAndLinks(p, status);
  return {
    uid: p.uid ? requireString(p.uid, 'uid', 128) : crypto.randomUUID(),
    ownerBotId: requireString(p.ownerBotId, 'ownerBotId', 128),
    chatId: requireString(p.chatId, 'chatId', 256),
    source: validateSource(p.source),
    title: requireString(p.title, 'title', ITEM_LIMITS.title),
    description: normalizeOptionalText(p.description, 'description', ITEM_LIMITS.description),
    doneMeans: normalizeOptionalText(p.doneMeans, 'doneMeans', ITEM_LIMITS.doneMeans),
    status, ...hierarchy, ...wait, offeredSessionId, syncMeta, waitCheckedAt: null, assigneeKind,
    ...extra, madeBy: p.madeBy ?? null,
  };
}

/** @param {any} params @param {string | undefined} status @param {boolean} hasReassign @param {{ isOwner?: boolean }} [options] */
function validateReasonAndAskOnSet(params, status, hasReassign, options = {}) {
  const isOwner = options?.isOwner === true;
  const reason = normalizeOptionalText(params.reason, 'reason', ITEM_LIMITS.note);
  const hasReason = reason !== null;
  if (status === 'canceled' && !hasReason && !isOwner) {
    throw new BotItemError('invalid_argument', 'Canceling an item requires a non-empty reason');
  }
  const allowForceDoneReason = isOwner && status === 'done' && params.force === true;
  if (hasReason && status !== 'canceled' && !hasReassign && !allowForceDoneReason) {
    throw new BotItemError('invalid_argument', 'reason can only be set when status is canceled, force-completing, or reassigning');
  }
  if (params.ask !== undefined && status !== 'needs_you') {
    throw new BotItemError('invalid_argument', 'ask can only be provided when setting status to needs_you');
  }
  return reason;
}

/** @param {any} params @param {boolean} hasStatus @param {string | undefined} status */
function validateWaitArgsOnSet(params, hasStatus, status) {
  const waitNote = params.waitNote !== undefined
    ? normalizeOptionalText(params.waitNote, 'waitNote', ITEM_LIMITS.note)
    : undefined;
  const waitUntil = params.waitUntil !== undefined ? parseWaitUntil(params.waitUntil) : undefined;
  if (hasStatus && status !== 'waiting' && (waitNote != null || waitUntil != null)) {
    throw new BotItemError('invalid_argument', 'waitNote and waitUntil can only be set when status is waiting');
  }
  return { waitNote, waitUntil };
}

/** @param {any} params @param {{ isOwner?: boolean }} [options] */
export function validateSetArgs(params, options = {}) {
  const isOwner = options?.isOwner === true;
  const hasStatus = params.status !== undefined;
  const status = hasStatus ? validateStatus(params.status) : undefined;
  const hasReassign = params.reassignTo != null && String(params.reassignTo).trim() !== '';
  const reason = validateReasonAndAskOnSet(params, status, hasReassign, { isOwner });
  const { waitNote, waitUntil } = validateWaitArgsOnSet(params, hasStatus, status);
  const images = normalizeAttachmentList(params.images, 'images', 20);
  const files = normalizeAttachmentList(params.files, 'files', 10);
  if (params.comment !== undefined && !hasStatus) {
    throw new BotItemError('invalid_argument', 'comment on set requires a status change');
  }
  if ((images.length > 0 || files.length > 0) && !hasStatus) {
    throw new BotItemError('invalid_argument', 'files/images on set require a status change');
  }
  return {
    hasStatus,
    status,
    force: isOwner && params.force === true,
    waitNote,
    waitUntil,
    ask: params.ask !== undefined ? validateAsk(params.ask) : undefined,
    reason,
    note: params.note !== undefined ? normalizeOptionalText(params.note, 'note', ITEM_LIMITS.note) : null,
    commentText: params.comment !== undefined ? normalizeOptionalText(params.comment, 'comment', ITEM_LIMITS.text) : null,
    images,
    files,
  };
}

/** @param {any} params @param {any} next */
export function collectFieldEdits(params, next) {
  /** @type {Record<string, any>} */
  const edits = {};
  if (params.title !== undefined) {
    const t = requireString(params.title, 'title', ITEM_LIMITS.title);
    if (t !== next.title) { edits.title = t; next.title = t; }
  }
  if (params.description !== undefined) {
    const d = normalizeOptionalText(params.description, 'description', ITEM_LIMITS.description);
    if (d !== next.description) { edits.description = d; next.description = d; }
  }
  if (params.doneMeans !== undefined) {
    const dm = normalizeOptionalText(params.doneMeans, 'doneMeans', ITEM_LIMITS.doneMeans);
    if (dm !== next.doneMeans) { edits.doneMeans = dm; next.doneMeans = dm; }
  }
  const updatingWaitingWithoutTransition = next.status === 'waiting' && (params.status === undefined || params.status === 'waiting');
  if (updatingWaitingWithoutTransition) {
    if (params.waitNote !== undefined) {
      const wn = normalizeOptionalText(params.waitNote, 'waitNote', ITEM_LIMITS.note);
      if (wn !== next.waitNote) { edits.waitNote = wn; next.waitNote = wn; }
    }
    if (params.waitUntil !== undefined) {
      const wu = parseWaitUntil(params.waitUntil);
      if (wu !== next.waitUntil) {
        edits.waitUntil = wu;
        next.waitUntil = wu;
        next.waitCheckedAt = null;
      }
    }
  } else if (!params.status && (
    (params.waitNote !== undefined && params.waitNote !== null && String(params.waitNote).trim() !== '')
    || (params.waitUntil !== undefined && params.waitUntil !== null)
  )) {
    throw new BotItemError('invalid_argument', 'waitNote and waitUntil require item status to be waiting');
  }
  return edits;
}

/** @param {any} command @param {any} principal */
export function resolveOwnerForceReason(command, principal) {
  const force = Boolean(principal?.isOwner && command?.force === true);
  const rawReason = normalizeOptionalText(command?.reason, 'reason', ITEM_LIMITS.note);
  if (rawReason && !force) {
    throw new BotItemError('invalid_argument', 'reason on done requires force=true');
  }
  return { force, forceReason: force ? rawReason : null };
}

/** @param {any} parsed @param {any} next @param {Record<string, any>} statusData @param {number} now */
function applyWaitStateOnTransition(parsed, next, statusData, now) {
  if (parsed.status !== 'waiting') {
    next.waitNote = null;
    next.waitUntil = null;
    next.waitCheckedAt = null;
    return;
  }
  next.waitNote = parsed.waitNote !== undefined ? parsed.waitNote : null;
  next.waitUntil = parsed.waitUntil !== undefined && parsed.waitUntil !== null
    ? parsed.waitUntil
    : (now + ITEM_LIMITS.waitDefaultMs);
  next.waitCheckedAt = null;
  if (next.waitNote) statusData.waitNote = next.waitNote;
  statusData.waitUntil = next.waitUntil;
}

/** @param {any} parsed */
function resolveCloseNoteOnTransition(parsed) {
  return parsed.status === 'canceled'
    ? (parsed.reason ?? parsed.note ?? null)
    : (parsed.note ?? parsed.reason ?? null);
}

/** @param {any} item @param {any} parsed @param {any} next @param {any} tx @param {any} actor @param {string|null} mail @param {number} now */
function applyStatusTransition(item, parsed, next, tx, actor, mail, now) {
  if (!parsed.hasStatus || parsed.status === item.status) return null;
  /** @type {Record<string, any>} */
  const statusData = { from: item.status, to: parsed.status };
  if (parsed.reason) statusData.reason = parsed.reason;
  if (parsed.status === 'done' && parsed.force && parsed.reason) statusData.forced = true;
  if (parsed.note) statusData.note = parsed.note;
  applyWaitStateOnTransition(parsed, next, statusData, now);
  const statusEv = tx.append('status', actor, statusData, mail, now);
  next.status = parsed.status;
  if (shouldRefreshActivity(actor)) next.lastActivityAt = now;
  if (parsed.status !== 'needs_you') {
    next.questionEvent = null;
    endSnooze(next, tx, actor, now, isClosedStatus(parsed.status) ? 'closed' : 'status');
  }
  if (isClosedStatus(parsed.status)) {
    next.closedAt = now;
    next.closeNote = resolveCloseNoteOnTransition(parsed);
    return isClosedStatus(item.status) ? null : statusEv;
  }
  next.closedAt = null;
  next.closeNote = null;
  return null;
}

/** @param {any} parsed @param {any} next @param {any} tx @param {any} actor @param {string|null} mail @param {number} now */
function applySetCommentOrQuestion(parsed, next, tx, actor, mail, now) {
  const hasAttachments = parsed.images.length > 0 || parsed.files.length > 0;
  const hasPayload = Boolean(parsed.commentText || parsed.ask || hasAttachments);
  if (parsed.status === 'needs_you' && hasPayload) {
    endSnooze(next, tx, actor, now, 'new_question');
    const text = parsed.commentText ?? (parsed.ask ? formatAskAsText(/** @type {any} */ (parsed.ask)) : null);
    const qData = {
      ...(text ? { text } : {}),
      ...(parsed.ask ? { ask: parsed.ask } : {}),
      ...(parsed.images.length ? { images: parsed.images } : {}),
      ...(parsed.files.length ? { files: parsed.files } : {}),
    };
    next.questionEvent = tx.append('commented', actor, qData, mail, now).id;
    if (shouldRefreshActivity(actor)) next.lastActivityAt = now;
    return;
  }
  if (parsed.hasStatus && (parsed.commentText || hasAttachments)) {
    const cData = {
      ...(parsed.commentText ? { text: parsed.commentText } : {}),
      ...(parsed.images.length ? { images: parsed.images } : {}),
      ...(parsed.files.length ? { files: parsed.files } : {}),
    };
    tx.append('commented', actor, cData, mail, now);
    if (shouldRefreshActivity(actor)) next.lastActivityAt = now;
  }
}

/** @param {any} item @param {any} parsed @param {any} next @param {any} tx @param {any} actor @param {string|null} mail @param {number} now */
export function applyStatusAndQuestion(item, parsed, next, tx, actor, mail, now) {
  const closeEvent = applyStatusTransition(item, parsed, next, tx, actor, mail, now);
  applySetCommentOrQuestion(parsed, next, tx, actor, mail, now);
  return closeEvent;
}

/** @param {any} params */
function parseOptionalQuestionRef(params) {
  const rawRef = params?.questionEventId ?? params?.answers;
  if (rawRef === undefined || rawRef === null) return null;
  return parseEventId(rawRef);
}

/** @param {any} params */
export function parseOwnerCommentParams(params) {
  const images = normalizeAttachmentList(params?.images, 'images', 20);
  const files = normalizeAttachmentList(params?.files, 'files', 10);
  const text = normalizeOptionalText(params?.text, 'text', ITEM_LIMITS.text);
  if (!text && images.length === 0 && files.length === 0) {
    throw new BotItemError('invalid_argument', 'Owner comment requires text, images, or files');
  }
  const requestId = params?.requestId ? requireString(params.requestId, 'requestId', 128) : null;
  const plain = params?.plain === true;
  const expectedQuestionId = parseOptionalQuestionRef(params);
  const askedInConversation = params?.askedInConversation !== undefined && params?.askedInConversation !== null
    ? normalizeOptionalText(params.askedInConversation, 'askedInConversation', 256)
    : null;
  return { images, files, text, requestId, plain, expectedQuestionId, askedInConversation };
}

/** @param {any} db @param {string} uid */
export function createTxContext(db, uid) {
  let actionId = 0;
  let versionDelta = 0;
  let lastEventId = 0;
  let othersLastEventId = 0;
  /** @type {any[]} */
  const events = [];

  const insertEventStmt = db.prepare(`
    INSERT INTO bot_item_events (item_uid, kind, actor, data, mail, action, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const setActionStmt = db.prepare('UPDATE bot_item_events SET action = ? WHERE id = ?');

  return {
    events,
    get versionDelta() { return versionDelta; },
    get lastEventId() { return lastEventId; },
    get othersLastEventId() { return othersLastEventId; },
    /**
     * @param {string} kind
     * @param {any} actor
     * @param {any} data
     * @param {string | null} mail
     * @param {number} now
     */
    append(kind, actor, data, mail, now) {
      const info = insertEventStmt.run(uid, kind, JSON.stringify(actor), JSON.stringify(data), mail, actionId, now);
      const id = Number(info.lastInsertRowid);
      if (actionId === 0) {
        actionId = id;
        setActionStmt.run(id, id);
      }
      versionDelta += 1;
      lastEventId = id;
      if (actor.kind !== 'owner') othersLastEventId = id;
      const ev = { id, eventId: formatEventId(id), itemUid: uid, kind, actor, data, mail, action: actionId, createdAt: now };
      events.push(ev);
      return ev;
    },
  };
}

/** @param {any} item */
export function itemMutableState(item) {
  return {
    ownerBotId: item.ownerBotId,
    chatId: item.chatId,
    title: item.title,
    description: item.description,
    doneMeans: item.doneMeans,
    status: item.status,
    questionEvent: item.questionEvent,
    closeNote: item.closeNote,
    snoozedUntil: item.snoozedUntil,
    waitNote: item.waitNote ?? null,
    waitUntil: item.waitUntil ?? null,
    waitCheckedAt: item.waitCheckedAt ?? null,
    assigneeKind: item.assigneeKind || 'bot',
    nodeKind: item.nodeKind || 'task',
    parentUid: item.parentUid ?? null,
    offeredSessionId: item.offeredSessionId ?? null,
    executorRef: item.executorRef ?? null,
    executionFence: Number(item.executionFence ?? 0),
    leaseUntil: item.leaseUntil ?? null,
    leaseBootEpoch: item.leaseBootEpoch ?? null,
    acceptedReviewUid: item.acceptedReviewUid ?? null,
    legacyDone: Boolean(item.legacyDone),
    originNodeId: item.originNodeId ?? '',
    syncMeta: item.syncMeta ?? null,
    closedAt: item.closedAt,
    lastActivityAt: item.lastActivityAt,
  };
}

export const HEX_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;
const HEX_SHA1_RE = /^[0-9a-f]{40}$/i;

/**
 * Parse a stored `candidate_digest` into its typed form.
 * Never treats a bare 64-char internal SHA-256 as a Git tree OID.
 * @param {any} value
 */
export function parseCandidateDigest(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return { kind: /** @type {const} */ ('none'), raw: '' };
  if (raw.startsWith('git-tree:')) {
    const hex = raw.slice('git-tree:'.length).trim();
    return HEX_OID_RE.test(hex)
      ? { kind: /** @type {const} */ ('git-tree'), treeOid: hex.toLowerCase(), raw }
      : { kind: /** @type {const} */ ('invalid'), raw };
  }
  if (raw.startsWith('commit-oid:')) {
    const hex = raw.slice('commit-oid:'.length).trim();
    return HEX_OID_RE.test(hex)
      ? { kind: /** @type {const} */ ('commit-oid'), commitOid: hex.toLowerCase(), raw }
      : { kind: /** @type {const} */ ('invalid'), raw };
  }
  if (raw.startsWith('spec-sha256:')) {
    return { kind: /** @type {const} */ ('spec-sha256'), hash: raw.slice('spec-sha256:'.length).trim(), raw };
  }
  if (HEX_SHA1_RE.test(raw)) {
    return { kind: /** @type {const} */ ('git-tree'), treeOid: raw.toLowerCase(), raw };
  }
  return { kind: /** @type {const} */ ('other'), raw };
}

/** @param {string | null | undefined} targetKey */
export function extractRepoPathFromTargetKey(targetKey) {
  const s = String(targetKey ?? '').trim();
  const idx = s.lastIndexOf('::');
  if (idx <= 0) return null;
  return s.slice(0, idx).trim() || null;
}

/** @param {import('node:sqlite').DatabaseSync} db @param {string} itemUid */
export function lookupRepoPathForItem(db, itemUid) {
  try {
    const byExec = db.prepare(
      'SELECT repo_root FROM bot_executions WHERE item_uid = ? AND repo_root IS NOT NULL ORDER BY updated_at DESC LIMIT 1',
    ).get(itemUid);
    if (byExec?.repo_root) return String(byExec.repo_root).trim();
  } catch { /* Table may not exist in minimal DBs */ }
  try {
    const byLink = db.prepare(`
      SELECT w.repo_root
      FROM bot_item_links l
      JOIN bot_worktrees w ON w.dispatch_id = l.ref
      WHERE l.item_uid = ? AND l.kind = 'dispatch' AND w.repo_root IS NOT NULL
      ORDER BY w.updated_at DESC LIMIT 1
    `).get(itemUid);
    if (byLink?.repo_root) return String(byLink.repo_root).trim();
  } catch { /* Ignore */ }
  return null;
}

const execFileAsync = promisify(execFile);
const GIT_TREE_OID_TIMEOUT_MS = 10_000;
const HARDENED_GIT_PREFIX = Object.freeze([...GIT_HARDENED_ARGS, '-c', 'protocol.ext.allow=never']);

/**
 * Validate inputs for Git tree OID resolution.
 * @param {string} repoPath
 * @param {string} ref
 */
function validateTreeOidInputs(repoPath, ref) {
  const dir = String(repoPath ?? '').trim();
  const target = String(ref ?? '').trim();
  if (!dir || !target || !fs.existsSync(dir)) {
    throw new BotItemError('invalid_argument', `Cannot resolve Git tree OID for "${target}" in "${dir}"`);
  }
  return { dir, target };
}

/** @param {string} stdout @param {string} target */
function validateTreeOidOutput(stdout, target) {
  const oid = String(stdout ?? '').trim();
  if (!HEX_OID_RE.test(oid)) {
    throw new BotItemError('invalid_argument', `Resolved tree OID for "${target}" is not a valid Git SHA`);
  }
  return oid.toLowerCase();
}

/**
 * Synchronously resolve `<ref>^{tree}` in `repoPath`. Fails closed on any error.
 * @param {string} repoPath
 * @param {string} ref
 */
export function resolveGitTreeOidSync(repoPath, ref) {
  const { dir, target } = validateTreeOidInputs(repoPath, ref);
  let stdout = '';
  try {
    stdout = execFileSync(
      'git',
      [...HARDENED_GIT_PREFIX, 'rev-parse', '--verify', '--end-of-options', `${target}^{tree}`],
      {
        cwd: dir,
        env: sanitizeGitEnv(),
        timeout: GIT_TREE_OID_TIMEOUT_MS,
        encoding: 'utf8',
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
  } catch (err) {
    throw new BotItemError(
      'invalid_argument',
      `Failed to resolve Git tree OID for "${target}" in "${dir}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return validateTreeOidOutput(stdout, target);
}

/**
 * Asynchronously resolve `<ref>^{tree}` in `repoPath` outside SQLite write transactions.
 * Fails closed on any error or timeout.
 * @param {string} repoPath
 * @param {string} ref
 */
export async function resolveGitTreeOidAsync(repoPath, ref) {
  const { dir, target } = validateTreeOidInputs(repoPath, ref);
  let stdout = '';
  try {
    const res = await execFileAsync(
      'git',
      [...HARDENED_GIT_PREFIX, 'rev-parse', '--verify', '--end-of-options', `${target}^{tree}`],
      {
        cwd: dir,
        env: sanitizeGitEnv(),
        timeout: GIT_TREE_OID_TIMEOUT_MS,
        encoding: 'utf8',
        windowsHide: true,
      },
    );
    stdout = String(res?.stdout ?? '');
  } catch (err) {
    throw new BotItemError(
      'invalid_argument',
      `Failed to resolve Git tree OID for "${target}" in "${dir}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return validateTreeOidOutput(stdout, target);
}

/** @param {string} raw @param {string} expectedHex @param {string} label */
function assertCallerTreeMatches(raw, expectedHex, label) {
  if (!raw) return;
  const parsed = parseCandidateDigest(raw);
  const callerHex = parsed.kind === 'git-tree' ? parsed.treeOid : (HEX_OID_RE.test(raw) ? raw.toLowerCase() : null);
  if (!callerHex || callerHex !== expectedHex) {
    throw new BotItemError('review_candidate_mismatch', label);
  }
}

/**
 * Resolve the exact expected Git tree OID for a review during publish.
 * Rejects mutable refs lacking a frozen `git-tree:` digest and validates `commit-oid:` pins.
 * @param {any} review
 * @param {string} sourceRef
 * @param {string} repoPath
 * @param {string | null | undefined} [callerExpectedTreeOid]
 */
export function resolveExpectedSourceTreeOidForPublish(review, sourceRef, repoPath, callerExpectedTreeOid = null) {
  const parsed = parseCandidateDigest(review?.candidateDigest);
  const callerRaw = String(callerExpectedTreeOid ?? '').trim();
  if (parsed.kind === 'git-tree') {
    assertCallerTreeMatches(callerRaw, parsed.treeOid, 'Caller expectedSourceTreeOid does not match frozen git-tree digest');
    return parsed.treeOid;
  }
  if (parsed.kind === 'commit-oid') {
    const cleanRef = String(sourceRef ?? '').trim().toLowerCase();
    if (!cleanRef || cleanRef !== parsed.commitOid) {
      throw new BotItemError('review_candidate_mismatch', `sourceRef (${sourceRef}) does not match frozen commit-oid (${parsed.commitOid})`);
    }
    let resolvedTree;
    try {
      resolvedTree = resolveGitTreeOidSync(repoPath, parsed.commitOid);
    } catch (err) {
      throw new BotItemError('review_candidate_mismatch', err instanceof Error ? err.message : String(err));
    }
    assertCallerTreeMatches(callerRaw, resolvedTree, 'Caller expectedSourceTreeOid does not match commit-oid tree');
    return resolvedTree;
  }
  throw new BotItemError(
    'review_candidate_mismatch',
    'Git publish requires a review frozen with a git-tree or immutable commit-oid digest',
  );
}

/** @param {string} frozenDigest @param {string} rawDigest */
export function candidateDigestsMatch(frozenDigest, rawDigest) {
  if (frozenDigest === rawDigest) return true;
  const a = parseCandidateDigest(frozenDigest);
  const b = parseCandidateDigest(rawDigest);
  if (a.kind === 'git-tree' && b.kind === 'git-tree') return a.treeOid === b.treeOid;
  if (a.kind === 'commit-oid' && b.kind === 'commit-oid') return a.commitOid === b.commitOid;
  return false;
}
