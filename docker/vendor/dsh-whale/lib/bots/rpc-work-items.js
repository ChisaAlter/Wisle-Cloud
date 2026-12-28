/**
 * Zero-trust Work Item RPC handlers and Git worktree review/publish RPC handlers
 * (`bots.work.diff`, `bots.work.merge`, `bots.work.discard`) composed into `rpc-router.js`.
 * Every item mutation routes through `itemsStore.applyItemCommand` with a host-authenticated
 * owner principal (never trusting `p.actor`).
 */
import path from 'node:path';
import { createGitWorktreeManager } from 'dsh-shared/git-worktree';
import { botMetaDir } from './fs-home.js';
import {
  parseCandidateDigest,
  resolveExpectedSourceTreeOidForPublish,
} from './items-reviews.js';
import { listRegisteredWorkspacesSync } from './service-projects.js';
import {
  isStrictlyInsideDir,
  isSymlinkPath,
  managedWorktreeRoots,
  resolveCanonicalPath,
} from './worktree-boundary.js';

/** @param {any} p */
function buildOwnerItemsListQuery(p = {}) {
  const statuses = Array.isArray(p.statuses) ? p.statuses : [];
  return {
    ownerBotId: p.botId ?? p.ownerBotId,
    openOnly: !p.includeClosed && !p.closedOnly && !statuses.length,
    closedOnly: p.closedOnly === true,
    attentionFirst: p.attentionFirst === true,
    onlyNeedsYou: p.onlyNeedsYou === true,
    limit: p.limit ?? 100,
    uids: p.uids, chatIds: p.chatIds, chatId: p.chatId, excludeChatId: p.excludeChatId,
    statuses, closedCursor: p.closedCursor, cursor: p.cursor, link: p.link,
  };
}

/** @param {any} p */
function normalizeOwnerSnoozeTargets(p) {
  if (Array.isArray(p?.items)) return p.items;
  if (Array.isArray(p?.uids)) return p.uids.map((/** @type {any} */ uid) => ({ uid }));
  const singleUid = p?.uid ?? p?.id;
  if (singleUid) {
    const entry = { uid: singleUid };
    if (p?.othersLastEventId !== undefined) {
      return [{ ...entry, othersLastEventId: p.othersLastEventId }];
    }
    return [entry];
  }
  return [];
}

/** @param {...any} values */
function firstTrimmed(...values) {
  for (const val of values) {
    if (val != null) {
      const s = String(val).trim();
      if (s) return s;
    }
  }
  return '';
}

/** @param {any} runtime @param {string | null} dispatchId */
function lookupDispatchContext(runtime, dispatchId) {
  if (!dispatchId) return { worktreeRec: null, execRec: null, workRec: null, linkedUid: null };
  const workStore = runtime.workStore ?? {};
  const worktreeRec = workStore.getWorktreeRecord ? workStore.getWorktreeRecord(dispatchId) : null;
  const execRec = workStore.getExecutionByDispatch ? workStore.getExecutionByDispatch(dispatchId) : null;
  const workRec = workStore.getWorkByDispatch ? workStore.getWorkByDispatch(dispatchId) : null;
  const linked = typeof runtime.itemsStore?.linksTo === 'function'
    ? runtime.itemsStore.linksTo('dispatch', dispatchId)
    : [];
  const linkedUid = Array.isArray(linked) && linked.length > 0 ? linked[0].uid : null;
  return { worktreeRec, execRec, workRec, linkedUid };
}

/** @param {any} runtime @param {string} itemUid @param {string | null} botId */
function resolveDispatchIdFromItem(runtime, itemUid, botId) {
  if (!itemUid) return null;
  const links = typeof runtime.itemsStore?.links === 'function' ? runtime.itemsStore.links(itemUid) : [];
  const dispatchLinks = Array.isArray(links) ? links.filter((/** @type {any} */ l) => l?.kind === 'dispatch' && l.ref) : [];
  if (dispatchLinks.length > 0) return String(dispatchLinks[dispatchLinks.length - 1].ref).trim() || null;
  const execs = typeof runtime.workStore?.listExecutions === 'function'
    ? runtime.workStore.listExecutions({ ...(botId ? { botId } : {}), limit: 100 })
    : [];
  const matched = Array.isArray(execs) ? execs.find((/** @type {any} */ e) => e?.itemUid === itemUid && e.dispatchId) : null;
  return matched ? String(matched.dispatchId).trim() : null;
}

/** @param {string} message @param {string} [code] */
function reviewError(message, code = 'review_candidate_mismatch') {
  return Object.assign(new Error(message), { code });
}

/** @param {string} message */
function boundaryError(message) {
  return Object.assign(new Error(message), { code: 'invalid_worktree_boundary' });
}

/** @param {any} runtime */
function resolveRuntimeMetaRoot(runtime) {
  if (runtime?.dshHome) return botMetaDir(runtime.dshHome);
  return typeof runtime?.metaRoot === 'string' && runtime.metaRoot.trim() ? runtime.metaRoot.trim() : null;
}

/** @param {string} a @param {string} b */
function sameCanonicalPath(a, b) {
  return resolveCanonicalPath(a) === resolveCanonicalPath(b);
}

/** @param {any[]} rows @param {string} target */
function matchesRowRepoRoot(rows, target) {
  return rows.some((row) => Boolean(row?.repoRoot) && resolveCanonicalPath(row.repoRoot) === target);
}

/** @param {any} runtime @param {string} repoPath @param {string | null} metaRoot */
function isKnownRepoPath(runtime, repoPath, metaRoot) {
  if (!repoPath) return false;
  const target = resolveCanonicalPath(repoPath);
  const workStore = runtime.workStore ?? {};
  const wtRows = typeof workStore.listWorktreeRecords === 'function' ? (workStore.listWorktreeRecords({ limit: 500 }) ?? []) : [];
  if (matchesRowRepoRoot(wtRows, target)) return true;
  const execRows = typeof workStore.listExecutions === 'function' ? (workStore.listExecutions({ limit: 500 }) ?? []) : [];
  if (matchesRowRepoRoot(execRows, target)) return true;
  const workspaces = listRegisteredWorkspacesSync(runtime, {
    dshHome: runtime.dshHome || undefined,
    extraForbiddenRoots: metaRoot ? [metaRoot] : [],
  });
  return workspaces.some((ws) => ws?.kind !== 'cloud' && typeof ws?.path === 'string' && ws.path && resolveCanonicalPath(ws.path) === target);
}

/** @param {any} review @param {any} p @param {string} repoPath @param {string} targetRef */
function assertReviewBinding(review, p, repoPath, targetRef) {
  const pathFields = new Set(['repoPath', 'worktreePath']);
  for (const [field, frozen] of Object.entries({
    repoPath, targetRef, expectedTargetOid: review.expectedOid, itemUid: review.itemUid,
    dispatchId: review.dispatchId, worktreePath: review.worktreePath, branchName: review.branchName,
  })) {
    if (!p[field] || !frozen) continue;
    const matches = pathFields.has(field) ? sameCanonicalPath(p[field], frozen) : p[field] === frozen;
    if (!matches) throw reviewError('Review binding changed: ' + field);
  }
  if (p.dispatchId && !review.dispatchId) throw reviewError('Dispatch not bound to this review');
  if ((p.worktreePath && !review.worktreePath) || (p.branchName && !review.branchName)) {
    throw reviewError('Worktree not bound to this review');
  }
}

/** @param {any} runtime @param {any} review @param {any} p */
function frozenTarget(runtime, review, p) {
  const key = review.targetKey || '';
  const sep = key.lastIndexOf('::');
  const callerRepo = firstTrimmed(p.repoPath);
  const repoPath = sep > 0 ? key.slice(0, sep) : callerRepo;
  const targetRef = sep > 0 ? key.slice(sep + 2) : (p.targetRef || 'HEAD');
  assertReviewBinding(review, p, repoPath, targetRef);
  if (sep <= 0 && callerRepo && !isKnownRepoPath(runtime, callerRepo, resolveRuntimeMetaRoot(runtime))) {
    throw boundaryError(`Refusing unregistered repository path: ${callerRepo}`);
  }
  return {
    activeReview: review, itemUid: review.itemUid, repoPath, targetRef, botId: review.submittedBy?.botId,
    dispatchId: review.dispatchId || null, worktreePath: review.worktreePath || null,
    trackedWorktreePath: review.worktreePath || null,
    baseRef: review.expectedOid || review.baseRef || undefined, branchName: review.branchName || null,
  };
}

/** @param {any} runtime @param {any} p */
function resolveWorkTarget(runtime, p) {
  const params = p ?? {};
  const requested = params.reviewUid ? runtime.itemsStore.getReview(params.reviewUid) : null;
  if (params.reviewUid && !requested) throw reviewError('Review no longer exists', 'review_changed');
  const suppliedUid = firstTrimmed(params.itemUid, params.uid);
  const direct = lookupDispatchContext(runtime, params.dispatchId);
  const linked = firstTrimmed(direct.execRec?.itemUid, direct.linkedUid);
  const itemUid = firstTrimmed(suppliedUid, requested?.itemUid, linked) || null;
  if ((requested && requested.itemUid !== itemUid) || (linked && linked !== itemUid)) throw reviewError('Review or dispatch belongs to another item');
  const activeReview = itemUid ? runtime.itemsStore.getActiveReview(itemUid) : null;
  if (requested && activeReview?.reviewUid !== requested.reviewUid) throw reviewError('Submission changed. Reload the item.', 'review_changed');
  if (activeReview?.kind === 'code') return frozenTarget(runtime, activeReview, params);
  if (requested) throw reviewError('Report reviews do not use Git');
  return unreviewedTarget(runtime, params, direct, itemUid, activeReview);
}

/**
 * Validate caller-supplied overrides against a tracked worktree/execution record.
 * @param {{ repoPath: string, worktreePath: string, branchName: string }} caller
 * @param {{ repoRoot: string, worktreePath: string, branchName: string }} tracked
 */
function assertTrackedTargetConsistency(caller, tracked) {
  if (caller.worktreePath && (!tracked.worktreePath || !sameCanonicalPath(caller.worktreePath, tracked.worktreePath))) {
    throw boundaryError('Caller worktreePath does not match tracked worktree record.');
  }
  if (caller.repoPath && (!tracked.repoRoot || !sameCanonicalPath(caller.repoPath, tracked.repoRoot))) {
    throw boundaryError('Caller repoPath does not match tracked worktree record.');
  }
  if (caller.branchName && (!tracked.branchName || caller.branchName !== tracked.branchName)) {
    throw boundaryError('Caller branchName does not match tracked worktree record.');
  }
  if (tracked.worktreePath && isSymlinkPath(tracked.worktreePath)) {
    throw boundaryError(`Refusing symbolic link worktree path: ${tracked.worktreePath}`);
  }
}

/**
 * Validate an untracked caller worktreePath inside `<metaRoot>/worktrees` and resolve
 * any existing tracked record matching its directory name.
 * @param {any} runtime
 * @param {string} callerWt
 * @param {string | null} metaRoot
 */
function lookupTrackedByWorktreePath(runtime, callerWt, metaRoot) {
  if (!metaRoot) {
    throw boundaryError(`Refusing untracked worktree path without managed root: ${callerWt}`);
  }
  const worktreesRoot = path.join(metaRoot, 'worktrees');
  if (isSymlinkPath(callerWt) || !isStrictlyInsideDir(worktreesRoot, callerWt)) {
    throw boundaryError(`Refusing worktree path outside managed directory: ${callerWt}`);
  }
  const rel = path.relative(resolveCanonicalPath(worktreesRoot), resolveCanonicalPath(callerWt));
  const dirDispatchId = rel.split(path.sep)[0] || '';
  if (!dirDispatchId) return null;
  const byDir = lookupDispatchContext(runtime, dirDispatchId);
  if (!byDir.worktreeRec && !byDir.execRec) return null;
  return { dispatchId: dirDispatchId, ctx: byDir };
}

/** @param {any} runtime @param {any} params @param {any} direct @param {string | null} itemUid @param {any} activeReview */
function unreviewedTarget(runtime, params, direct, itemUid, activeReview) {
  let dispatchId = firstTrimmed(params.dispatchId) || resolveDispatchIdFromItem(runtime, itemUid || '', params.botId);
  let ctx = params.dispatchId ? direct : lookupDispatchContext(runtime, dispatchId);
  const caller = {
    repoPath: firstTrimmed(params.repoPath),
    worktreePath: firstTrimmed(params.worktreePath),
    branchName: firstTrimmed(params.branchName),
  };
  const metaRoot = resolveRuntimeMetaRoot(runtime);

  if (!ctx.worktreeRec && !ctx.execRec && caller.worktreePath) {
    const matched = lookupTrackedByWorktreePath(runtime, caller.worktreePath, metaRoot);
    if (matched) {
      dispatchId = matched.dispatchId;
      ctx = matched.ctx;
    }
  }

  const wt = ctx.worktreeRec ?? {};
  const ex = ctx.execRec ?? {};
  const tracked = {
    repoRoot: firstTrimmed(wt.repoRoot, ex.repoRoot),
    worktreePath: firstTrimmed(wt.worktreePath, ex.worktreePath),
    branchName: firstTrimmed(wt.branchName, ex.branchName),
  };
  const hasTracked = Boolean(ctx.worktreeRec || ctx.execRec);

  if (hasTracked) {
    assertTrackedTargetConsistency(caller, tracked);
    return {
      dispatchId, botId: firstTrimmed(ctx.workRec?.botId, wt.botId, ex.botId),
      repoPath: tracked.repoRoot, worktreePath: tracked.worktreePath,
      trackedWorktreePath: tracked.worktreePath || null,
      branchName: tracked.branchName || null,
      baseRef: firstTrimmed(params.baseRef, wt.baseSha, ex.baseSha) || undefined,
      itemUid, activeReview,
    };
  }

  if (caller.repoPath && !isKnownRepoPath(runtime, caller.repoPath, metaRoot)) {
    throw boundaryError(`Refusing unregistered repository path: ${caller.repoPath}`);
  }
  return {
    dispatchId, botId: firstTrimmed(ctx.workRec?.botId),
    repoPath: caller.repoPath, worktreePath: caller.worktreePath,
    trackedWorktreePath: null,
    branchName: null,
    baseRef: firstTrimmed(params.baseRef) || undefined,
    itemUid, activeReview,
  };
}

/**
 * Build zero-trust item RPC handlers using the authenticated host owner principal.
 * @param {any} runtime
 * @param {any} ownerPrincipal
 * @param {(runtime: any, reason: string) => void} triggerOwedMail
 * @param {(runtime: any, trigger: string) => void} scheduleOwedMailReconcile
 */
export function buildItemRpcHandlers(runtime, ownerPrincipal, triggerOwedMail, scheduleOwedMailReconcile) {
  const { itemsStore, botsStore, eventBus } = runtime;
  const hostAdapter = itemsStore.createHostItemAdapter(ownerPrincipal);

  /** @param {any} p */
  const ownerShow = (p) => {
    const uid = String(p?.uid ?? p?.id ?? '');
    const item = itemsStore.viewRows([uid])[0];
    if (!item) throw Object.assign(new Error(`Item not found: ${uid}`), { code: 'not_found' });
    return {
      item,
      links: item.links,
      reviews: itemsStore.listReviews ? itemsStore.listReviews(uid) : [],
      dependencies: itemsStore.listDependencies ? itemsStore.listDependencies(uid) : [],
      ...(p?.latest === true || p?.before != null
        ? itemsStore.eventsBefore(uid, { before: p?.before, limit: p?.limit })
        : itemsStore.events(uid, { after: p?.after ?? 0, limit: p?.limit })),
    };
  };

  /** @param {any} p */
  const ownerStatus = (p) => {
    const uids = p?.uids ?? (p?.uid ? [p.uid] : []);
    const res = hostAdapter.apply({
      type: 'owner_status',
      uids,
      status: p?.status,
      reason: p?.reason,
      note: p?.note,
      ...(p?.force === true ? { force: true } : {}),
      requestId: p?.requestId,
    });
    const affected = [...new Set((res.updated ?? []).map((/** @type {any} */ i) => i.ownerBotId))];
    if (affected.length) {
      eventBus.emit({ botIds: affected, kinds: ['items'] });
      triggerOwedMail(runtime, 'ownerStatus');
    }
    return res;
  };

  /** @param {any} p */
  const ownerSnooze = (p) => {
    const res = hostAdapter.apply({
      type: 'owner_snooze',
      items: normalizeOwnerSnoozeTargets(p),
      until: p?.until ?? null,
    });
    const affected = [...new Set((res.items ?? []).map((/** @type {any} */ i) => i.ownerBotId))];
    if (affected.length) eventBus.emit({ botIds: affected, kinds: ['items'] });
    if (runtime.hasCustomWakeBot) scheduleOwedMailReconcile(runtime, 'ownerSnooze');
    return res;
  };

  /** @param {any} p */
  const ownerComment = (p) => {
    const res = hostAdapter.apply({
      type: 'owner_comment',
      uid: p?.uid ?? p?.id,
      text: p?.text,
      images: p?.images,
      files: p?.files,
      requestId: p?.requestId,
      questionEventId: p?.questionEventId ?? p?.answers,
      plain: p?.plain === true,
      askedInConversation: p?.askedInConversation,
    });
    if (!res.deduplicated) {
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      triggerOwedMail(runtime, 'ownerComment');
    }
    return res;
  };

  /** @param {any} p */
  const reassignItem = (p) => {
    const uid = String(p?.uid ?? p?.id ?? p?.itemUid ?? '');
    const res = itemsStore.reassignItem(uid, {
      toBotId: p?.toBotId ?? p?.ownerBotId ?? p?.targetBotId,
      assigneeKind: p?.assigneeKind,
      reason: p?.reason ?? p?.note,
      toChatId: p?.toChatId,
      dshHome: runtime.dshHome,
      botsStore,
    }, ownerPrincipal);
    const affected = [...new Set([res.previousOwnerBotId, res.item.ownerBotId].filter(Boolean))];
    if (affected.length) eventBus.emit({ botIds: affected, kinds: ['items'] });
    if (res.mailQueued) triggerOwedMail(runtime, 'reassign');
    return res;
  };

  return {
    'bots.items.owner.list': (/** @type {any} */ p) => {
      const { items, counts, pending, nextCursor } = itemsStore.listView(buildOwnerItemsListQuery(p ?? {}));
      return { items, counts: { review: 0, ...counts }, pending, nextCursor,
        latestEventId: itemsStore.latestEventId(p?.botId ?? p?.ownerBotId ?? null) };
    },
    'bots.items.owner.show': ownerShow,
    'bots.items.detail': ownerShow,
    'bots.items.owner.opened': (/** @type {any} */ p) => {
      const botId = String(p?.botId ?? p?.id ?? '');
      const seen = Number.isInteger(p?.eventId) ? p.eventId : itemsStore.latestEventId(botId);
      const previous = botsStore.getBot(botId)?.itemsSeen ?? 0;
      if (seen > previous) {
        botsStore.updateBot(botId, { itemsSeen: seen });
        eventBus.emit({ botIds: [botId], kinds: ['bot'] });
      }
      return { ok: true, botId, itemsSeen: Math.max(previous, seen) };
    },
    'bots.items.owner.review': (/** @type {any} */ p) => {
      const review = itemsStore.getActiveReview(p?.uid);
      if (!review || review.reviewUid !== p?.reviewUid || review.phase === 'publishing') {
        throw reviewError('Submission changed. Reload the item.', 'review_changed');
      }
      if (p.action !== 'return' && p.action !== 'accept') throw reviewError('Unknown review action', 'invalid_argument');
      const result = hostAdapter.apply(p.action === 'return'
        ? { type: 'reject_review', reviewUid: review.reviewUid, reason: p.reason }
        : { type: 'owner_accept', uid: review.itemUid, reviewUid: review.reviewUid });
      eventBus.emit({ botIds: [result.item.ownerBotId], kinds: ['items'] });
      if (p.action === 'return') triggerOwedMail(runtime, 'review_returned');
      return result;
    },
    'bots.items.owner.status': ownerStatus,
    'bots.items.ownerStatus': ownerStatus,
    'bots.items.owner.snooze': ownerSnooze,
    'bots.items.ownerSnooze': ownerSnooze,
    'bots.items.owner.comment': ownerComment,
    'bots.items.ownerComment': ownerComment,
    'bots.items.owner.reassign': reassignItem,
    'bots.items.ownerReassign': reassignItem,
    'bots.items.reassign': reassignItem,
    'bots.items.add': (/** @type {any} */ p) => {
      const { actor: _ignored, principal: _ignoredP, ...rest } = p ?? {};
      const res = hostAdapter.apply({ ...rest, type: 'create' });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.set': (/** @type {any} */ p) => {
      const { actor: _ignored, principal: _ignoredP, ...rest } = p ?? {};
      const res = hostAdapter.apply({ ...rest, type: 'update', uid: p?.uid ?? p?.id });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.comment': (/** @type {any} */ p) => {
      const { actor: _ignored, principal: _ignoredP, ...rest } = p ?? {};
      const res = hostAdapter.apply({ ...rest, type: 'comment', uid: p?.uid ?? p?.id });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.done': (/** @type {any} */ p) => {
      const uid = p?.uid ?? p?.id;
      const res = hostAdapter.apply({ type: 'owner_accept', uid, note: p?.note, requestId: p?.requestId });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.cancel': (/** @type {any} */ p) => {
      const res = hostAdapter.apply({
        type: 'cancel',
        uid: p?.uid ?? p?.id,
        reason: p?.reason,
        note: p?.note,
        requestId: p?.requestId,
      });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.link': (/** @type {any} */ p) => {
      const res = hostAdapter.apply({ type: 'link', uid: p?.uid ?? p?.id, links: p?.links ?? [] });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.recordVerdict': (/** @type {any} */ p) => {
      const res = hostAdapter.apply({
        type: 'record_review_verdict',
        uid: p?.uid ?? p?.id,
        reviewUid: p?.reviewUid,
        verdict: p?.verdict,
        requireClaim: p?.requireClaim === true,
        summary: p?.summary ?? p?.note,
      });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.claimVerdict': (/** @type {any} */ p) => {
      const res = hostAdapter.apply({
        type: 'claim_review_verdict',
        uid: p?.uid ?? p?.id,
        reviewUid: p?.reviewUid,
        note: p?.note ?? p?.reason,
        ...(p?.overrideBlocking === true ? { overrideBlocking: true } : {}),
      });
      eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
      return res;
    },
    'bots.items.list': (/** @type {any} */ p) => itemsStore.list({
      ...(p ?? {}),
      ...(p?.botId !== undefined ? { botId: p.botId } : {}),
      ...(p?.ownerBotId !== undefined ? { ownerBotId: p.ownerBotId } : {}),
      ...(Array.isArray(p?.botIds) ? { botIds: p.botIds } : {}),
      ...(Array.isArray(p?.uids) ? { uids: p.uids } : {}),
      ...(Array.isArray(p?.chatIds) ? { chatIds: p.chatIds } : {}),
      ...(p?.closedCursor !== undefined ? { closedCursor: p.closedCursor } : {}),
      ...(p?.closedOnly !== undefined ? { closedOnly: p.closedOnly === true } : {}),
      ...(p?.cursor !== undefined ? { cursor: p.cursor } : {}),
      ...(p?.link !== undefined ? { link: p.link } : {}),
    }),
    'bots.items.show': (/** @type {any} */ p) => {
      const uid = String(p?.uid ?? p?.id ?? '');
      const item = itemsStore.get(uid);
      if (!item) throw Object.assign(new Error(`Item not found: ${uid}`), { code: 'not_found' });
      return { item, links: itemsStore.links(uid), ...itemsStore.events(uid, { after: p?.after ?? 0 }) };
    },
  };
}

const HEX_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

/** @param {any} activeReview @param {any} p */
function assertCallerMatchesFrozenReview(activeReview, p) {
  const params = p ?? {};
  const callerSource = firstTrimmed(params.sourceRef, params.candidateOid);
  if (callerSource && activeReview.candidateOid && callerSource !== activeReview.candidateOid) {
    throw Object.assign(
      new Error(`sourceRef (${callerSource}) does not match frozen review candidateOid (${activeReview.candidateOid})`),
      { code: 'review_candidate_mismatch', data: { reviewUid: activeReview.reviewUid } },
    );
  }
  const callerDigest = firstTrimmed(params.candidateDigest);
  if (callerDigest && activeReview.candidateDigest && callerDigest !== activeReview.candidateDigest) {
    const a = parseCandidateDigest(activeReview.candidateDigest);
    const b = parseCandidateDigest(callerDigest);
    const sameTree = a.kind === 'git-tree' && b.kind === 'git-tree' && a.treeOid === b.treeOid;
    const sameCommit = a.kind === 'commit-oid' && b.kind === 'commit-oid' && a.commitOid === b.commitOid;
    if (!sameTree && !sameCommit) {
      throw Object.assign(
        new Error('Requested candidateDigest does not match frozen review candidateDigest'),
        { code: 'review_candidate_mismatch', data: { reviewUid: activeReview.reviewUid } },
      );
    }
  }
}

/** @param {any} gitManager @param {any} target @param {any} params */
async function inspectReview(gitManager, target, params) {
  const review = target.activeReview;
  assertCallerMatchesFrozenReview(review, params);
  const source = review.candidateOid;
  if (!source || !HEX_OID_RE.test(source)) throw reviewError('Resubmit this review with a frozen commit');
  const expectedTree = resolveExpectedSourceTreeOidForPublish(review, source, target.repoPath, params.expectedSourceTreeOid);
  const snapshot = await gitManager.inspect({
    repoPath: target.repoPath, worktreePath: target.worktreePath, baseRef: target.baseRef,
    targetRef: target.targetRef, frozenOid: source, frozenHeadOid: review.frozenHeadOid,
  });
  if (snapshot.candidateOid !== source || snapshot.treeOid !== expectedTree) throw reviewError('Review candidate no longer matches the frozen tree');
  const targetChanged = Boolean(review.expectedOid && snapshot.targetOid !== review.expectedOid);
  return { ...snapshot, targetChanged, reviewUid: review.reviewUid };
}

/** @param {any} gitManager @param {any} target @param {any} review @param {any} params */
async function resolveFrozenReviewMergeRefs(gitManager, target, review, params) {
  const snapshot = await inspectReview(gitManager, target, params);
  if (snapshot.checkoutChanged) throw reviewError('Worker checkout changed. Submit the new changes for review.');
  if (snapshot.targetChanged) throw reviewError('Target changed. Review the new baseline.', 'oid_drift');
  return {
    targetRef: target.targetRef, sourceRef: review.candidateOid,
    expectedTargetOid: review.expectedOid || params.expectedTargetOid || snapshot.targetOid,
    expectedSourceTreeOid: snapshot.treeOid, candidateDigest: review.candidateDigest,
  };
}

/** @param {any} gitManager @param {any} target @param {any} p */
async function resolveMergeRefs(gitManager, target, p) {
  const params = p ?? {};
  const targetRef = firstTrimmed(params.targetRef) || 'HEAD';
  let sourceRef = firstTrimmed(params.sourceRef, target.branchName);
  let expectedTargetOid = firstTrimmed(params.expectedTargetOid) || undefined;
  let expectedSourceTreeOid = firstTrimmed(params.expectedSourceTreeOid) || undefined;
  let candidateDigest = firstTrimmed(params.candidateDigest) || undefined;

  if (target.worktreePath && (!sourceRef || !expectedTargetOid || !expectedSourceTreeOid)) {
    const inspected = await gitManager.inspect({
      repoPath: target.repoPath, worktreePath: target.worktreePath,
      baseRef: target.baseRef, targetRef,
    });
    sourceRef = firstTrimmed(params.sourceRef, inspected.candidateOid, inspected.headOid);
    expectedTargetOid = expectedTargetOid || inspected.targetOid || undefined;
    expectedSourceTreeOid = expectedSourceTreeOid || inspected.treeOid || undefined;
    candidateDigest = candidateDigest || inspected.treeOid || undefined;
  }
  if (!sourceRef) {
    throw Object.assign(new Error('sourceRef or worktree branch is required for bots.work.merge'), { code: 'invalid_argument' });
  }
  return { targetRef, sourceRef, expectedTargetOid, expectedSourceTreeOid, candidateDigest };
}

/** @param {any} ctx @param {any} target @param {any} p */
async function executeMergeOrPublish(ctx, target, p) {
  const { itemsStore, hostAdapter, gitManager } = ctx;
  const params = p ?? {};
  if (!target.itemUid && !params.reviewUid) {
    const refs = await resolveMergeRefs(gitManager, target, params);
    const merge = await gitManager.merge({
      repoPath: target.repoPath, sourceRef: refs.sourceRef, targetRef: refs.targetRef,
      expectedTargetOid: refs.expectedTargetOid, expectedSourceTreeOid: refs.expectedSourceTreeOid,
      strategy: params.strategy || 'merge',
    });
    if (!merge.ok) {
      throw Object.assign(new Error(merge.reason || 'Git merge failed'), { code: merge.code || 'publish_conflict', data: merge });
    }
    return { merge };
  }
  let activeReview = target.activeReview;
  if (activeReview?.kind === 'report') throw reviewError('Accept reports directly, without a Git merge');
  const refs = activeReview
    ? await resolveFrozenReviewMergeRefs(gitManager, target, activeReview, params)
    : await resolveMergeRefs(gitManager, target, params);
  if (!activeReview) {
    const submitCmd = {
      type: 'submit_for_review', uid: target.itemUid, dispatchId: target.dispatchId,
      candidateOid: refs.sourceRef, candidateDigest: refs.expectedSourceTreeOid || refs.candidateDigest || refs.sourceRef,
      targetKey: `${target.repoPath}::${refs.targetRef}`, expectedOid: refs.expectedTargetOid,
      profileId: params.profileId,
    };
    const submitted = typeof hostAdapter.submitForReviewAsync === 'function'
      ? await hostAdapter.submitForReviewAsync(submitCmd)
      : hostAdapter.apply(submitCmd);
    activeReview = submitted.review;
  }
  return hostAdapter.publishReviewWithGit({
    uid: activeReview.itemUid, reviewUid: activeReview.reviewUid,
    repoPath: target.repoPath, sourceRef: activeReview.candidateOid, targetRef: refs.targetRef,
    expectedTargetOid: refs.expectedTargetOid, expectedSourceTreeOid: refs.expectedSourceTreeOid,
    strategy: params.strategy || 'merge', autoApprove: true, note: params.note, gitManager,
  });
}

/** @param {any} runtime @param {any} gitManager @param {any} target @param {boolean} allowFallbackBranch */
async function reclaimWorktreeIfNeeded(runtime, gitManager, target, allowFallbackBranch) {
  if (target.dispatchId && typeof runtime.worktreeRunner?.cleanupWorktree === 'function') {
    return runtime.worktreeRunner.cleanupWorktree(target.dispatchId);
  }
  const shouldReclaim = Boolean(target.worktreePath) || (allowFallbackBranch && Boolean(target.branchName));
  if (!shouldReclaim) return null;
  const metaRoot = resolveRuntimeMetaRoot(runtime);
  const managedRoots = managedWorktreeRoots(metaRoot, target.trackedWorktreePath || null);
  const cleanup = await gitManager.reclaim({
    repoPath: target.repoPath || undefined,
    worktreePath: target.worktreePath || undefined,
    branchName: target.branchName || undefined,
    managedRoots,
    force: true,
  });
  if (cleanup?.ok && target.dispatchId) runtime.workStore?.markWorktreeCleaned?.(target.dispatchId);
  return cleanup;
}

/** @param {any} itemsStore @param {any} hostAdapter @param {any} target @param {any} p */
function rejectActiveWorkReview(itemsStore, hostAdapter, target, p) {
  if (!target.itemUid && !p?.reviewUid) return { review: null, botId: null };
  const activeReview = p?.reviewUid
    ? itemsStore.getReview(p.reviewUid)
    : itemsStore.getActiveReview(target.itemUid);
  if (!activeReview || !['pending', 'verifying', 'approved', 'publishing'].includes(activeReview.phase)) {
    return { review: null, botId: null };
  }
  const rej = hostAdapter.apply({
    type: 'reject_review', reviewUid: activeReview.reviewUid,
    reason: p?.reason || 'Work discarded by owner',
  });
  return { review: rej.review, botId: rej.item?.ownerBotId ?? null };
}

/**
 * Build worktree inspection, two-phase publish merge, and discard RPC handlers
 * (`bots.work.diff`, `bots.work.merge`, `bots.work.discard`).
 * @param {any} runtime
 * @param {any} ownerPrincipal
 */
export function buildWorkPublishRpcHandlers(runtime, ownerPrincipal) {
  const { itemsStore, workStore, eventBus } = runtime;
  const hostAdapter = itemsStore.createHostItemAdapter(ownerPrincipal);
  const gitManager = runtime.gitManager ?? createGitWorktreeManager();
  const ctx = { itemsStore, hostAdapter, gitManager };

  return {
    'bots.work.diff': async (/** @type {any} */ p) => {
      const target = resolveWorkTarget(runtime, p);
      if (!target.worktreePath && !target.repoPath) {
        throw Object.assign(new Error('dispatchId, worktreePath, or repoPath is required'), { code: 'invalid_argument' });
      }
      const inspected = target.activeReview?.kind === 'code' ? await inspectReview(gitManager, target, p) : await gitManager.inspect({
        repoPath: target.repoPath || undefined,
        worktreePath: target.worktreePath || undefined,
        baseRef: target.baseRef,
        targetRef: p?.targetRef || 'HEAD',
        peerRefs: Array.isArray(p?.peerRefs) ? p.peerRefs : undefined,
      });
      return { ...inspected, dispatchId: target.dispatchId, itemUid: target.itemUid, branchName: target.branchName };
    },

    'bots.work.merge': async (/** @type {any} */ p) => {
      const target = resolveWorkTarget(runtime, p);
      if (!target.repoPath) {
        throw Object.assign(new Error('repoPath (or tracked dispatchId) is required for bots.work.merge'), { code: 'invalid_argument' });
      }
      const publishResult = await executeMergeOrPublish(ctx, target, p);
      const cleanup = p?.cleanup !== false && target.dispatchId
        ? await reclaimWorktreeIfNeeded(runtime, gitManager, target, false)
        : null;
      const affectedBot = firstTrimmed(publishResult?.item?.ownerBotId, target.botId) || null;
      if (affectedBot) eventBus?.emit?.({ botIds: [affectedBot], kinds: ['items', 'workers'] });
      return { ok: true, dispatchId: target.dispatchId, ...publishResult, cleanup };
    },

    'bots.work.discard': async (/** @type {any} */ p) => {
      const target = resolveWorkTarget(runtime, p);
      if (target.activeReview?.kind === 'code') {
        const snapshot = await inspectReview(gitManager, target, p);
        if (snapshot.checkoutChanged) throw reviewError('Worktree changed since submission. Review again before discarding.');
        if (itemsStore.getActiveReview(target.itemUid)?.reviewUid !== target.activeReview.reviewUid) throw reviewError('Submission changed', 'review_changed');
      }
      const rejected = rejectActiveWorkReview(itemsStore, hostAdapter, target, p);
      const cleanup = await reclaimWorktreeIfNeeded(runtime, gitManager, target, true);
      if (target.dispatchId) workStore?.closeWorkByDispatch?.(target.dispatchId, { reason: 'owner_reset' });
      const affectedBot = firstTrimmed(target.botId, rejected.botId) || null;
      if (affectedBot) eventBus?.emit?.({ botIds: [affectedBot], kinds: ['items', 'workers'] });
      return { ok: true, discarded: true, dispatchId: target.dispatchId, review: rejected.review, cleanup };
    },
  };
}
