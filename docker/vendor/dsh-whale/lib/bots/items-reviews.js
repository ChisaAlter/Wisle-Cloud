/**
 * DAG dependency management (recursive CTE cycle check), tamper-proof host
 * `verifyProfiles` resolution, and two-phase anti-swap review/publish state
 * machine for `items-store.js`.
 */
import crypto from 'node:crypto';
import {
  computeDispatchFingerprint,
  freezeDelivery,
  freezeDeliveryAsync,
  holdCandidateAsync,
  projectDelivery,
} from './review-delivery.js';
import { createGitWorktreeManager } from 'dsh-shared/git-worktree';
import { assertVerdictClaimedIfRequired } from './review-verdict-gate.js';
import {
  HEX_OID_RE,
  candidateDigestsMatch,
  computeItemSpecDigest,
  createTxContext,
  endSnooze,
  enqueueJournalOutboxInTx,
  extractRepoPathFromTargetKey,
  itemMutableState,
  lookupRepoPathForItem,
  parseCandidateDigest,
  resolveExpectedSourceTreeOidForPublish,
  resolveGitTreeOidAsync,
  resolveGitTreeOidSync,
  resolveOwnerForceReason,
  sha256Digest,
  shouldRefreshActivity,
} from './items-helpers.js';
export { parseCandidateDigest, resolveExpectedSourceTreeOidForPublish, resolveGitTreeOidSync };
import {
  BotItemError,
  ITEM_LIMITS,
  isClosedStatus,
  mapReviewRow,
  normalizeOptionalText,
  requireString,
  shouldQueueMail,
  validatePrincipal,
} from './items-validation.js';

/**
 * Resolve a host-protected verify profile (injected outside `<botHome>`).
 * @param {any} verifyProfiles
 * @param {string | null | undefined} profileId
 */
export function resolveHostVerifyProfile(verifyProfiles, profileId) {
  const id = typeof profileId === 'string' ? profileId.trim() : '';
  if (!id) return { profileId: null, profile: null, profileDigest: null };
  let profile = null;
  if (verifyProfiles instanceof Map) {
    profile = verifyProfiles.get(id) ?? null;
  } else if (typeof verifyProfiles === 'function') {
    profile = verifyProfiles(id) ?? null;
  } else if (verifyProfiles && typeof verifyProfiles === 'object') {
    profile = Object.prototype.hasOwnProperty.call(verifyProfiles, id) ? verifyProfiles[id] : null;
  }
  if (!profile || typeof profile !== 'object') {
    throw new BotItemError('invalid_argument', `Unknown host verify profile: ${id}`, { profileId: id });
  }
  return { profileId: id, profile, profileDigest: sha256Digest(profile) };
}

/**
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} itemUid
 * @param {string} prerequisiteUid
 */
export function wouldDependencyCreateCycle(db, itemUid, prerequisiteUid) {
  if (itemUid === prerequisiteUid) return true;
  const hit = db.prepare(`
    WITH RECURSIVE reach(uid) AS (
      SELECT ?
      UNION
      SELECT d.prerequisite_uid
      FROM bot_item_dependencies d
      JOIN reach r ON d.item_uid = r.uid
    )
    SELECT 1 AS hit FROM reach WHERE uid = ? LIMIT 1
  `).get(prerequisiteUid, itemUid);
  return Boolean(hit);
}

/**
 * Add a leaf-task dependency inside an active `BEGIN IMMEDIATE` transaction.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {any} item
 * @param {any} prerequisite
 * @param {number} now
 */
export function addDependencyInTx(db, item, prerequisite, now) {
  if (item.nodeKind !== 'task' || prerequisite.nodeKind !== 'task') {
    throw new BotItemError('invalid_argument', 'Dependencies may only link leaf task items');
  }
  if (item.uid === prerequisite.uid) {
    throw new BotItemError('dependency_cycle', `Item ${item.uid} cannot depend on itself`);
  }
  if (prerequisite.legacyDone) {
    throw new BotItemError(
      'invalid_argument',
      `Legacy done item ${prerequisite.uid} cannot serve as a dependency credential`,
      { prerequisiteUid: prerequisite.uid },
    );
  }
  if (wouldDependencyCreateCycle(db, item.uid, prerequisite.uid)) {
    throw new BotItemError(
      'dependency_cycle',
      `Adding prerequisite ${prerequisite.uid} to ${item.uid} would create a dependency cycle`,
      { itemUid: item.uid, prerequisiteUid: prerequisite.uid },
    );
  }
  const info = db.prepare(`
    INSERT OR IGNORE INTO bot_item_dependencies (item_uid, prerequisite_uid, created_at)
    VALUES (?, ?, ?)
  `).run(item.uid, prerequisite.uid, now);
  return Number(info.changes ?? 0) > 0;
}

/**
 * Verify all prerequisites of `itemUid` are verified `done` (never `legacy_done = 1`).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} itemUid
 */
export function assertDependenciesSatisfied(db, itemUid) {
  const blocking = db.prepare(`
    SELECT p.uid, p.number, p.status, p.legacy_done, p.accepted_review_uid
    FROM bot_item_dependencies d
    JOIN bot_items p ON p.uid = d.prerequisite_uid
    WHERE d.item_uid = ?
      AND (p.status != 'done' OR p.legacy_done != 0 OR p.accepted_review_uid IS NULL)
  `).all(itemUid);
  if (blocking.length > 0) {
    throw new BotItemError(
      'dependency_blocked',
      `Item ${itemUid} has ${blocking.length} unsatisfied prerequisite(s)`,
      {
        uid: itemUid,
        blockingPrerequisites: blocking.map((r) => ({
          uid: r.uid,
          number: r.number,
          status: r.status,
          legacyDone: Boolean(r.legacy_done),
        })),
      },
    );
  }
}

/**
 * Create review & publish operations bound to `items-store.js` primitives.
 * @param {{
 *   db: import('node:sqlite').DatabaseSync,
 *   assertWritable?: () => void,
 *   requireItem: (uid: string) => any,
 *   persistItemMeta: (item: any, fields: any, tx: any, now: number) => void,
 *   markItemOwedMailSentStmt: any,
 *   assertNoOpenBlocking: (item: any, now: number, opts?: { force?: boolean, reason?: string | null }) => void,
 *   verifyProfiles?: any,
 *   gitManager?: any,
 * }} deps
 */
export function createItemReviewOps(deps) {
  const {
    db,
    assertWritable = () => {},
    requireItem,
    persistItemMeta,
    markItemOwedMailSentStmt,
    assertNoOpenBlocking,
    verifyProfiles = null,
    gitManager = null,
  } = deps;

  const submission = db.prepare(`
    SELECT actor, data FROM bot_item_events WHERE item_uid = ? AND kind = 'review'
      AND json_extract(data, '$.action') = 'submitted' AND json_extract(data, '$.reviewUid') = ? LIMIT 1
  `);
  /** @param {any} row */
  function delivery(row) {
    return row ? projectDelivery(mapReviewRow(row), submission.get(row.item_uid, row.review_uid)) : null;
  }
  const selectReviewByUid = db.prepare('SELECT * FROM bot_item_reviews WHERE review_uid = ?');
  const selectActiveReviewByItem = db.prepare(`
    SELECT * FROM bot_item_reviews
    WHERE item_uid = ? AND phase IN ('pending', 'verifying', 'approved', 'publishing')
    LIMIT 1
  `);
  const selectReviewsByItem = db.prepare(
    'SELECT * FROM bot_item_reviews WHERE item_uid = ? ORDER BY run_generation DESC, updated_at DESC',
  );
  const selectMaxGenStmt = db.prepare(
    'SELECT coalesce(max(run_generation), 0) AS max_gen FROM bot_item_reviews WHERE item_uid = ?',
  );

  /** @param {string} reviewUid */
  function getReview(reviewUid) {
    return delivery(selectReviewByUid.get(String(reviewUid)));
  }

  /** @param {string} itemUid */
  function getActiveReview(itemUid) {
    return delivery(selectActiveReviewByItem.get(String(itemUid)));
  }

  /** @param {string} itemUid */
  function listReviews(itemUid) {
    return selectReviewsByItem.all(String(itemUid)).map(delivery);
  }

  /** @param {any} command @param {any} item @param {string} specDigest @param {string | null} candidateOid @param {string | null} targetKey */
  function resolveExplicitOrSpecDigest(command, item, specDigest, candidateOid, targetKey) {
    const explicitTree = normalizeOptionalText(command.treeOid, 'treeOid', 128);
    if (explicitTree) {
      const clean = explicitTree.startsWith('git-tree:') ? explicitTree.slice('git-tree:'.length).trim() : explicitTree;
      if (!HEX_OID_RE.test(clean)) {
        throw new BotItemError('invalid_argument', `Invalid treeOid: ${explicitTree}`);
      }
      return { digest: `git-tree:${clean.toLowerCase()}`, repoPath: null };
    }
    const rawDigest = normalizeOptionalText(command.candidateDigest, 'candidateDigest', 256);
    if (rawDigest) {
      return { digest: HEX_OID_RE.test(rawDigest) ? `git-tree:${rawDigest.toLowerCase()}` : rawDigest, repoPath: null };
    }
    if (!candidateOid) return { digest: `spec-sha256:${sha256Digest({ specDigest, version: item.version })}`, repoPath: null };
    const repoPath = normalizeOptionalText(command.repoPath, 'repoPath', 2000)
      ?? extractRepoPathFromTargetKey(targetKey)
      ?? lookupRepoPathForItem(db, item.uid);
    if (repoPath) return { digest: null, repoPath };
    if (HEX_OID_RE.test(candidateOid)) return { digest: `commit-oid:${candidateOid.toLowerCase()}`, repoPath: null };
    return { digest: `spec-sha256:${sha256Digest({ specDigest, candidateOid, version: item.version })}`, repoPath: null };
  }

  /** @param {any} command @param {any} item @param {string} specDigest @param {string | null} candidateOid @param {string | null} targetKey */
  function resolveSubmittedCandidateDigest(command, item, specDigest, candidateOid, targetKey) {
    const resolved = resolveExplicitOrSpecDigest(command, item, specDigest, candidateOid, targetKey);
    if (resolved.digest !== null) return resolved.digest;
    return `git-tree:${resolveGitTreeOidSync(String(resolved.repoPath), String(candidateOid))}`;
  }

  /** @param {any} command @param {any} item @param {string} specDigest @param {string | null} candidateOid @param {string | null} targetKey */
  async function resolveSubmittedCandidateDigestAsync(command, item, specDigest, candidateOid, targetKey) {
    const resolved = resolveExplicitOrSpecDigest(command, item, specDigest, candidateOid, targetKey);
    if (resolved.digest !== null) return resolved.digest;
    return `git-tree:${await resolveGitTreeOidAsync(String(resolved.repoPath), String(candidateOid))}`;
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function validateSubmittableItem(command, principal, now) {
    const item = requireItem(command.uid ?? command.id);
    if (principal.isBot && principal.botId !== item.ownerBotId) {
      throw new BotItemError('not_owner', `Bot ${principal.botId} does not own item ${item.uid}`);
    }
    if (isClosedStatus(item.status)) {
      throw new BotItemError('item_closed', `Cannot submit closed item ${item.uid} for review`);
    }
    if (item.nodeKind !== 'task') {
      throw new BotItemError('invalid_argument', 'Only leaf task items can be submitted for review');
    }
    assertNoOpenBlocking(item, now);
    const existing = getActiveReview(item.uid);
    if (existing?.phase === 'publishing') {
      throw new BotItemError('publish_conflict', `Item ${item.uid} already has a publishing review ${existing.reviewUid}`);
    }
    return { item, existing };
  }

  /** @param {any} prefrozen @param {any} item @param {any} command @param {string} specDigest */
  function resolveSubmissionSnapshotInTx(prefrozen, item, command, specDigest) {
    if (!prefrozen) {
      const frozen = freezeDelivery(db, item.uid, command);
      const candidateDigest = resolveSubmittedCandidateDigest(
        command, item, specDigest, frozen.candidateOid, frozen.targetKey,
      );
      const reviewUid = command.reviewUid ? requireString(command.reviewUid, 'reviewUid', 128) : crypto.randomUUID();
      return { ...frozen, candidateDigest, reviewUid };
    }
    const currentFp = computeDispatchFingerprint(db, item.uid, command);
    if (currentFp !== prefrozen.dispatchFingerprint) {
      throw new BotItemError('review_candidate_mismatch', 'Dispatch state changed during review submission');
    }
    const candidateDigest = !prefrozen.candidateOid && !command.treeOid && !command.candidateDigest
      ? `spec-sha256:${sha256Digest({ specDigest, version: item.version })}`
      : prefrozen.candidateDigest;
    return {
      candidateOid: prefrozen.candidateOid,
      targetKey: prefrozen.targetKey,
      expectedOid: prefrozen.expectedOid,
      binding: prefrozen.binding,
      candidateDigest,
      reviewUid: prefrozen.reviewUid,
    };
  }

  /** @param {any} command @param {any} principal @param {number} now @param {any} [options] */
  function submitForReviewInTx(command, principal, now, options = {}) {
    const { item, existing } = validateSubmittableItem(command, principal, now);
    const specDigest = computeItemSpecDigest(item);
    const { candidateOid, targetKey, expectedOid, binding, candidateDigest, reviewUid } = resolveSubmissionSnapshotInTx(
      options?._prefrozenReview ?? null, item, command, specDigest,
    );
    if (existing) {
      db.prepare("UPDATE bot_item_reviews SET phase = 'superseded', updated_at = ? WHERE review_uid = ?")
        .run(now, existing.reviewUid);
    }
    const profileMeta = resolveHostVerifyProfile(command.verifyProfiles ?? verifyProfiles, command.profileId);
    const runGeneration = Number(selectMaxGenStmt.get(item.uid)?.max_gen ?? 0) + 1;
    db.prepare(`
      INSERT INTO bot_item_reviews (
        review_uid, item_uid, phase, spec_digest, candidate_digest,
        profile_id, profile_digest, target_key, expected_oid, candidate_oid,
        run_generation, approver_principal, created_at, updated_at
      ) VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
    `).run(
      reviewUid, item.uid, specDigest, candidateDigest,
      profileMeta.profileId, profileMeta.profileDigest,
      targetKey, expectedOid, candidateOid, runGeneration, now, now,
    );

    const tx = createTxContext(db, item.uid);
    const mail = shouldQueueMail(item, principal.actor) ? 'owed' : null;
    const next = itemMutableState(item);
    if (item.status !== 'review') {
      tx.append('status', principal.actor, { from: item.status, to: 'review', reviewUid }, mail, now);
      next.status = 'review';
      next.questionEvent = null;
      next.leaseUntil = null;
      endSnooze(next, tx, principal.actor, now, 'review');
    }
    tx.append('review', principal.actor, {
      action: 'submitted',
      reviewUid, binding,
      candidateDigest,
      candidateOid,
      targetKey,
      expectedOid,
      profileId: profileMeta.profileId,
      profileDigest: profileMeta.profileDigest,
      note: normalizeOptionalText(command.note, 'note', ITEM_LIMITS.note),
    }, mail, now);
    if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), review: getReview(reviewUid), events: tx.events, closeEvent: null };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function approveReviewInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only an authenticated owner or host principal may approve a review');
    }
    const review = command.reviewUid
      ? getReview(command.reviewUid)
      : getActiveReview(requireItem(command.uid ?? command.id).uid);
    if (!review) throw new BotItemError('not_found', 'Active review not found');
    if (review.phase !== 'pending' && review.phase !== 'verifying') {
      throw new BotItemError('invalid_argument', `Cannot approve review in phase ${review.phase}`);
    }
    if (command.expectedCandidateDigest && review.candidateDigest !== command.expectedCandidateDigest) {
      throw new BotItemError('oid_drift', 'Candidate digest mismatch during review approval');
    }
    const item = requireItem(review.itemUid);
    if (command.verifySpecDigest !== false && review.specDigest && review.specDigest !== computeItemSpecDigest(item)) {
      throw new BotItemError('item_changed', 'Item specification changed after review submission');
    }
    db.prepare(`
      UPDATE bot_item_reviews
      SET phase = 'approved', approver_principal = ?, updated_at = ?
      WHERE review_uid = ? AND phase IN ('pending', 'verifying')
    `).run(principal.approverPrincipal, now, review.reviewUid);

    const tx = createTxContext(db, item.uid);
    tx.append('review', principal.actor, {
      action: 'approved',
      reviewUid: review.reviewUid,
      approverPrincipal: principal.approverPrincipal,
    }, null, now);
    const next = itemMutableState(item);
    if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), review: getReview(review.reviewUid), events: tx.events, closeEvent: null };
  }

  /** @param {any} command @param {any} review */
  function resolvePublishTargetFields(command, review) {
    const targetKey = normalizeOptionalText(command.targetKey, 'targetKey', 512) ?? review.targetKey;
    const expectedOid = normalizeOptionalText(command.expectedOid, 'expectedOid', 128) ?? review.expectedOid;
    if ((review.targetKey && targetKey !== review.targetKey) || (review.expectedOid && expectedOid !== review.expectedOid)) {
      throw new BotItemError('review_candidate_mismatch', 'Target changed; review the new baseline before publishing');
    }
    const rawCandOid = normalizeOptionalText(command.candidateOid, 'candidateOid', 128);
    const rawDigest = normalizeOptionalText(command.candidateDigest ?? command.expectedSourceTreeOid, 'candidateDigest', 256);
    if (review.candidateDigest && rawDigest && !candidateDigestsMatch(review.candidateDigest, rawDigest)) {
      throw new BotItemError('review_candidate_mismatch', 'Candidate digest does not match frozen review digest');
    }
    if (review.candidateOid && rawCandOid && review.candidateOid !== rawCandOid) {
      throw new BotItemError('review_candidate_mismatch', 'Candidate OID does not match frozen review OID');
    }
    return {
      targetKey,
      expectedOid,
      candidateOid: review.candidateOid ?? rawCandOid,
      candidateDigest: review.candidateDigest ?? rawDigest,
    };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function beginPublishInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only an authenticated owner or host principal may begin publish');
    }
    const review = command.reviewUid
      ? getReview(command.reviewUid)
      : getActiveReview(requireItem(command.uid ?? command.id).uid);
    if (!review) throw new BotItemError('not_found', 'Review not found for publish');
    const allowedStart = command.autoApprove === true ? ['pending', 'verifying', 'approved'] : ['approved'];
    if (!allowedStart.includes(review.phase)) {
      throw new BotItemError('invalid_argument', `Cannot begin publish from review phase ${review.phase}`);
    }
    const item = requireItem(review.itemUid);
    if (isClosedStatus(item.status)) {
      throw new BotItemError('item_closed', `Item ${item.uid} is already closed`);
    }
    assertDependenciesSatisfied(db, item.uid);

    const { targetKey, expectedOid, candidateOid, candidateDigest } = resolvePublishTargetFields(command, review);
    try {
      db.prepare(`
        UPDATE bot_item_reviews
        SET phase = 'publishing', target_key = ?, expected_oid = ?, candidate_oid = ?,
            candidate_digest = ?, approver_principal = ?, updated_at = ?
        WHERE review_uid = ? AND phase IN ('pending', 'verifying', 'approved')
      `).run(targetKey, expectedOid, candidateOid, candidateDigest, principal.approverPrincipal, now, review.reviewUid);
    } catch (err) {
      if (/UNIQUE constraint failed/i.test(String(/** @type {any} */ (err)?.message ?? err))) {
        throw new BotItemError('publish_conflict', `Another review is already publishing to target ${targetKey}`, {
          targetKey, reviewUid: review.reviewUid,
        });
      }
      throw err;
    }

    const tx = createTxContext(db, item.uid);
    tx.append('review', principal.actor, {
      action: 'publishing', reviewUid: review.reviewUid, targetKey, expectedOid, candidateOid,
    }, null, now);
    persistItemMeta(item, itemMutableState(item), tx, now);
    return { item: requireItem(item.uid), review: getReview(review.reviewUid), events: tx.events, closeEvent: null };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function settlePublishInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only an authenticated owner or host principal may settle publish');
    }
    const review = command.reviewUid
      ? getReview(command.reviewUid)
      : getActiveReview(requireItem(command.uid ?? command.id).uid);
    if (!review) throw new BotItemError('not_found', 'Review not found to settle');
    if (review.phase !== 'publishing') {
      throw new BotItemError('invalid_argument', `Review ${review.reviewUid} must be in publishing phase to settle (got ${review.phase})`);
    }
    if (command.candidateDigest && review.candidateDigest && command.candidateDigest !== review.candidateDigest) {
      throw new BotItemError('oid_drift', 'Candidate digest mismatch during settle');
    }
    if (command.candidateOid && review.candidateOid && command.candidateOid !== review.candidateOid) {
      throw new BotItemError('oid_drift', 'Candidate OID mismatch during settle');
    }

    const item = requireItem(review.itemUid);
    if (isClosedStatus(item.status)) {
      throw new BotItemError('item_closed', `Item ${item.uid} is already closed`);
    }
    assertDependenciesSatisfied(db, item.uid);
    assertVerdictClaimedIfRequired(db, item.uid, review.reviewUid, command);

    db.prepare(`
      UPDATE bot_item_reviews
      SET phase = 'settled', approver_principal = coalesce(approver_principal, ?), updated_at = ?
      WHERE review_uid = ? AND phase = 'publishing'
    `).run(principal.approverPrincipal, now, review.reviewUid);

    const tx = createTxContext(db, item.uid);
    const note = normalizeOptionalText(command.note, 'note', ITEM_LIMITS.note);
    const next = itemMutableState(item);
    next.status = 'done';
    next.acceptedReviewUid = review.reviewUid;
    next.closedAt = now;
    next.closeNote = note;
    next.questionEvent = null;
    next.leaseUntil = null;
    endSnooze(next, tx, principal.actor, now, 'closed');
    const closeEvent = tx.append('status', principal.actor, {
      from: item.status,
      to: 'done',
      reviewUid: review.reviewUid,
      ...(command.mergedCommitOid ? { mergedCommitOid: String(command.mergedCommitOid) } : {}),
      ...(note ? { note } : {}),
    }, null, now);
    if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
    persistItemMeta(item, next, tx, now);
    markItemOwedMailSentStmt.run(item.uid);
    const nextVersion = item.version + tx.versionDelta;
    enqueueJournalOutboxInTx(db, item, next, nextVersion, now);
    return { item: requireItem(item.uid), review: getReview(review.reviewUid), events: tx.events, closeEvent };
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function rejectReviewInTx(command, principal, now) {
    if (!principal.isTrustedHostOrOwner) {
      throw new BotItemError('unauthorized', 'Only an authenticated owner or host principal may reject a review');
    }
    const review = command.reviewUid
      ? getReview(command.reviewUid)
      : getActiveReview(requireItem(command.uid ?? command.id).uid);
    if (!review) throw new BotItemError('not_found', 'Active review not found');
    if (review.phase === 'settled' || review.phase === 'rejected' || review.phase === 'superseded') {
      throw new BotItemError('invalid_argument', `Cannot reject review in phase ${review.phase}`);
    }
    const nextPhase = command.nextPhase === 'approved' && review.phase === 'publishing' ? 'approved' : 'rejected';
    db.prepare('UPDATE bot_item_reviews SET phase = ?, updated_at = ? WHERE review_uid = ?')
      .run(nextPhase, now, review.reviewUid);

    const item = requireItem(review.itemUid);
    const tx = createTxContext(db, item.uid);
    const next = itemMutableState(item);
    const reason = normalizeOptionalText(command.reason, 'reason', ITEM_LIMITS.note);
    tx.append('review', principal.actor, {
      action: nextPhase,
      reviewUid: review.reviewUid,
      ...(reason ? { reason } : {}),
    }, null, now);
    if (nextPhase === 'rejected' && item.status === 'review') {
      const fallbackStatus = command.returnStatus === 'needs_you' ? 'needs_you' : 'planned';
      tx.append('status', principal.actor, { from: 'review', to: fallbackStatus, reviewUid: review.reviewUid, ...(reason ? { reason } : {}) }, 'owed', now);
      next.status = fallbackStatus;
    }
    if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
    persistItemMeta(item, next, tx, now);
    return { item: requireItem(item.uid), review: getReview(review.reviewUid), events: tx.events, closeEvent: null };
  }

  /** @param {any} item @param {any} command @param {any} principal @param {number} now */
  function settleOwnerAcceptReviewInTx(item, command, principal, now) {
    const existing = getActiveReview(item.uid);
    if (command.reviewUid && command.reviewUid !== existing?.reviewUid) throw new BotItemError('review_changed', 'This submission is no longer active');
    if (existing && (existing.kind === 'code' || existing.phase === 'publishing')) {
      throw new BotItemError('publish_conflict', `Item ${item.uid} has an active publishable review (${existing.reviewUid}); complete two-phase publish instead`);
    }
    const reviewUid = existing?.reviewUid ?? crypto.randomUUID();
    if (existing) {
      if (existing.specDigest !== computeItemSpecDigest(item)) throw new BotItemError('item_changed', 'Item changed after submission');
      db.prepare("UPDATE bot_item_reviews SET phase = 'settled', approver_principal = ?, updated_at = ? WHERE review_uid = ?")
        .run(principal.approverPrincipal, now, reviewUid);
      return reviewUid;
    }
    const runGeneration = Number(selectMaxGenStmt.get(item.uid)?.max_gen ?? 0) + 1;
    db.prepare(`
      INSERT INTO bot_item_reviews (
        review_uid, item_uid, phase, spec_digest, candidate_digest,
        profile_id, profile_digest, target_key, expected_oid, candidate_oid,
        run_generation, approver_principal, created_at, updated_at
      ) VALUES (?, ?, 'settled', ?, 'owner_accepted', NULL, NULL, NULL, NULL, NULL, ?, ?, ?, ?)
    `).run(reviewUid, item.uid, computeItemSpecDigest(item), runGeneration, principal.approverPrincipal, now, now);
    return reviewUid;
  }

  /** @param {any} command @param {any} principal @param {number} now */
  function ownerAcceptInTx(command, principal, now) {
    if (!principal.isOwner) throw new BotItemError('unauthorized', 'Direct owner acceptance requires an authenticated owner principal');
    const item = requireItem(command.uid ?? command.id);
    if (isClosedStatus(item.status)) throw new BotItemError('item_closed', `Item ${item.uid} is already closed`);
    if (item.nodeKind !== 'task') throw new BotItemError('invalid_argument', 'Use status update to close a group item');
    const { force, forceReason } = resolveOwnerForceReason(command, principal);
    assertNoOpenBlocking(item, now, force ? { force: true, reason: forceReason } : {});
    assertDependenciesSatisfied(db, item.uid);

    const reviewUid = settleOwnerAcceptReviewInTx(item, command, principal, now);
    assertVerdictClaimedIfRequired(db, item.uid, reviewUid, command);
    const tx = createTxContext(db, item.uid);
    const note = normalizeOptionalText(command.note, 'note', ITEM_LIMITS.note);
    const next = itemMutableState(item);
    next.status = 'done';
    next.acceptedReviewUid = reviewUid;
    next.closedAt = now;
    next.closeNote = note ?? forceReason ?? null;
    next.questionEvent = null;
    next.leaseUntil = null;
    endSnooze(next, tx, principal.actor, now, 'closed');
    const closeEvent = tx.append('status', principal.actor, {
      from: item.status, to: 'done', reviewUid,
      ...(note ? { note } : {}),
      ...(forceReason ? { reason: forceReason, forced: true } : {}),
    }, null, now);
    next.lastActivityAt = now;
    persistItemMeta(item, next, tx, now);
    markItemOwedMailSentStmt.run(item.uid);
    enqueueJournalOutboxInTx(db, item, next, item.version + tx.versionDelta, now);
    return { item: requireItem(item.uid), review: getReview(reviewUid), events: tx.events, closeEvent };
  }

  /** @param {any} applyItemCommand @param {any} review @param {any} mergeRes @param {any} principal */
  function rejectFailedGitMerge(applyItemCommand, review, mergeRes, principal) {
    const mergeCode = mergeRes?.code || 'merge_failed';
    const mergeReason = mergeRes?.reason || '';
    const isDrift = mergeCode === 'target_ref_drifted' || mergeCode === 'source_tree_mismatch';
    applyItemCommand({
      type: 'reject_review',
      reviewUid: review.reviewUid,
      nextPhase: mergeCode === 'dirty_target_worktree' ? 'approved' : 'rejected',
      reason: `${mergeCode}: ${mergeReason}`.trim(),
    }, principal);
    throw new BotItemError(
      isDrift ? 'oid_drift' : 'publish_conflict',
      mergeReason || 'Git merge failed during two-phase publish',
      { reviewUid: review.reviewUid, mergeResult: mergeRes },
    );
  }

  /**
   * Host two-phase anti-swap Git publish driver:
   * 1) DB transaction locks `target_key` in `phase = 'publishing'`
   * 2) `git-worktree.merge` advances target ref with `expectedTargetOid` & `expectedSourceTreeOid` CAS
   * 3) Final DB transaction marks review `'settled'`, item `'done'`, and writes `bot_journal_outbox`
   * @param {(cmd: any, principal: any, opts?: any) => any} applyItemCommand
   * @param {any} params
   * @param {any} principal
   */
  /** @param {any} p @param {string} repoPath */
  function preValidateGitPublish(p, repoPath) {
    const preReview = p.reviewUid ? getReview(p.reviewUid) : (p.uid ? getActiveReview(requireItem(p.uid).uid) : null);
    if (!preReview) return p.candidateDigest ?? p.expectedSourceTreeOid;
    const candRef = String(p.sourceRef ?? p.candidateOid ?? preReview.candidateOid ?? '').trim();
    const tree = resolveExpectedSourceTreeOidForPublish(preReview, candRef, repoPath, p.expectedSourceTreeOid);
    if (candRef !== preReview.candidateOid && resolveGitTreeOidSync(repoPath, candRef) !== tree) {
      throw new BotItemError('oid_drift', 'Source branch changed since this candidate was submitted');
    }
    if (p.candidateDigest) return p.candidateDigest;
    return parseCandidateDigest(preReview.candidateDigest).kind === 'commit-oid'
      ? preReview.candidateDigest
      : p.expectedSourceTreeOid;
  }

  /** @param {any} applyItemCommand @param {any} review @param {string} sourceRef @param {string} repoPath @param {any} p @param {any} principal */
  function resolvePublishTreeOrReject(applyItemCommand, review, sourceRef, repoPath, p, principal) {
    try {
      return resolveExpectedSourceTreeOidForPublish(review, sourceRef, repoPath, p.expectedSourceTreeOid);
    } catch (err) {
      applyItemCommand({
        type: 'reject_review', reviewUid: review.reviewUid,
        reason: err instanceof Error ? err.message : String(err),
      }, principal);
      throw err;
    }
  }

  /** @param {any} applyItemCommand @param {any} params @param {any} principal */
  async function publishReviewWithGit(applyItemCommand, params, principal) {
    const p = params ?? {};
    const repoPath = requireString(p.repoPath, 'repoPath', 2000);
    const targetRef = p.targetRef ? String(p.targetRef).trim() : 'HEAD';
    const candidateDigest = preValidateGitPublish(p, repoPath);
    const begun = applyItemCommand({
      type: 'begin_publish',
      uid: p.uid,
      reviewUid: p.reviewUid,
      targetKey: `${repoPath}::${targetRef}`,
      expectedOid: p.expectedTargetOid,
      candidateOid: p.sourceRef ?? p.candidateOid,
      candidateDigest,
      autoApprove: p.autoApprove === true,
    }, principal);

    const review = begun.review;
    const sourceRef = String(review.candidateOid ?? p.sourceRef ?? '').trim();
    if (!sourceRef) {
      applyItemCommand({ type: 'reject_review', reviewUid: review.reviewUid, reason: 'missing_source_ref' }, principal);
      throw new BotItemError('invalid_argument', 'publishReviewWithGit requires sourceRef or review.candidateOid');
    }
    const expectedSourceTreeOid = resolvePublishTreeOrReject(applyItemCommand, review, sourceRef, repoPath, p, principal);

    const mgr = p.gitManager ?? gitManager ?? createGitWorktreeManager();
    const mergeRes = await mgr.merge({
      repoPath,
      sourceRef,
      targetRef,
      expectedTargetOid: p.expectedTargetOid ?? review.expectedOid ?? undefined,
      expectedSourceTreeOid,
      strategy: p.strategy || 'merge',
    });
    if (!mergeRes?.ok) rejectFailedGitMerge(applyItemCommand, review, mergeRes, principal);

    const settled = applyItemCommand({
      type: 'settle_publish',
      reviewUid: review.reviewUid,
      candidateOid: review.candidateOid ?? undefined,
      candidateDigest: review.candidateDigest ?? undefined,
      mergedCommitOid: mergeRes.commitOid,
      note: p.note,
    }, principal);
    return { ...settled, merge: mergeRes };
  }

  /** @param {any} review @param {string} label */
  async function unpinReviewBestEffort(review, label) {
    if (!review?.frozenHeadOid) return;
    try { await holdCandidateAsync(review, false); }
    catch (error) { console.warn(label, error); }
  }

  /** @param {any} frozen @param {string} reviewUid */
  function buildPinnedReview(frozen, reviewUid) {
    if (!frozen.binding?.frozenHeadOid || !frozen.targetKey || !frozen.candidateOid) return null;
    return {
      reviewUid,
      candidateOid: frozen.candidateOid,
      targetKey: frozen.targetKey,
      frozenHeadOid: frozen.binding.frozenHeadOid,
    };
  }

  /** @param {Record<string, any>} submitCmd @param {Record<string, any>} options */
  function resolveCommandNow(submitCmd, options) {
    if (Number.isFinite(options?.now)) return Number(options.now);
    if (Number.isFinite(submitCmd.now)) return Number(submitCmd.now);
    return Date.now();
  }

  /**
   * Asynchronously freeze Git candidate metadata & pin synthetic refs outside SQLite
   * write transactions, then commit purely in-DB via `applyItemCommand`.
   * @param {any} applyItemCommand
   * @param {Record<string, any>} command
   * @param {any} principal
   * @param {Record<string, any>} [options]
   */
  async function submitForReviewAsync(applyItemCommand, command, principal, options = {}) {
    assertWritable();
    const validPrincipal = validatePrincipal(principal);
    /** @type {Record<string, any>} */
    const submitCmd = { ...(command ?? {}), type: 'submit_for_review' };
    const { item } = validateSubmittableItem(submitCmd, validPrincipal, resolveCommandNow(submitCmd, options));

    const frozen = await freezeDeliveryAsync(db, item.uid, submitCmd);
    const specDigest = computeItemSpecDigest(item);
    const candidateDigest = await resolveSubmittedCandidateDigestAsync(
      submitCmd, item, specDigest, frozen.candidateOid, frozen.targetKey,
    );
    const reviewUid = submitCmd.reviewUid ? requireString(submitCmd.reviewUid, 'reviewUid', 128) : crypto.randomUUID();
    const pinnedReview = buildPinnedReview(frozen, reviewUid);
    if (pinnedReview) await holdCandidateAsync(pinnedReview, true);

    /** @type {any} */
    let releasedReview = null;
    let result;
    try {
      result = applyItemCommand(submitCmd, validPrincipal, {
        ...(options ?? {}),
        _prefrozenReview: { ...frozen, candidateDigest, reviewUid },
        _skipSyncHold: true,
        _onReleasedReview: (/** @type {any} */ rel) => { releasedReview = rel; },
      });
    } catch (err) {
      await unpinReviewBestEffort(pinnedReview, '[dsh-whale] Could not clean up pre-pinned review ref');
      throw err;
    }

    if (result?.deduplicated && result.review?.reviewUid !== reviewUid) {
      await unpinReviewBestEffort(pinnedReview, '[dsh-whale] Could not clean up deduplicated review ref');
    }
    await unpinReviewBestEffort(releasedReview, '[dsh-whale] Could not release completed review ref');
    return result;
  }

  return {
    getReview,
    getActiveReview,
    listReviews,
    submitForReviewInTx,
    submitForReviewAsync,
    approveReviewInTx,
    beginPublishInTx,
    settlePublishInTx,
    rejectReviewInTx,
    ownerAcceptInTx,
    publishReviewWithGit,
  };
}
