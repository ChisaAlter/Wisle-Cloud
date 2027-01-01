/**
 * Optional Independent Review Verdict Gate for Bot Work Items.
 * Opt-in per item/review: items with no recorded verdict behave identically
 * to standard review/accept flows.
 */
import { createTxContext, itemMutableState, shouldRefreshActivity } from './items-helpers.js';
import { BotItemError, ITEM_LIMITS, normalizeOptionalText } from './items-validation.js';

const VALID_VERDICTS = new Set(['pass', 'revise', 'reject']);

/**
 * Query the latest verdict / claim event for a given `(itemUid, reviewUid)`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} itemUid
 * @param {string} reviewUid
 */
export function getLatestReviewVerdict(db, itemUid, reviewUid) {
  const row = db.prepare(`
    SELECT id, actor, data, created_at
    FROM bot_item_events
    WHERE item_uid = ?
      AND kind = 'review'
      AND json_extract(data, '$.reviewUid') = ?
      AND json_extract(data, '$.action') IN ('verdict', 'verdict_claimed', 'verdict_overridden')
    ORDER BY id DESC
    LIMIT 1
  `).get(String(itemUid), String(reviewUid));
  if (!row) return null;
  let data = {};
  try { data = JSON.parse(String(row.data ?? '{}')); } catch { data = {}; }
  return {
    eventId: Number(row.id),
    actor: String(row.actor ?? ''),
    createdAt: Number(row.created_at ?? 0),
    ...data,
  };
}

/**
 * Enforce the optional independent review verdict gate before closing an item.
 * No-op when no verdict exists, when already claimed, or when explicitly bypassed.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} itemUid
 * @param {string} reviewUid
 * @param {any} command
 */
export function assertVerdictClaimedIfRequired(db, itemUid, reviewUid, command = {}) {
  if (command?.acknowledgeVerdict === true || command?.force === true) return;
  const latest = /** @type {any} */ (getLatestReviewVerdict(db, itemUid, reviewUid));
  if (!latest || latest.action !== 'verdict') return;
  if (latest.verdict === 'reject' || latest.verdict === 'revise') {
    throw new BotItemError(
      'review_verdict_blocking',
      'Independent review verdict requires revision before closing',
      { reviewUid, verdict: latest.verdict, summary: latest.summary ?? null },
    );
  }
  if (latest.verdict === 'pass' && latest.requireClaim === true) {
    throw new BotItemError(
      'review_verdict_unclaimed',
      'Independent review verdict must be claimed before closing',
      { reviewUid, verdict: latest.verdict, summary: latest.summary ?? null },
    );
  }
}

/**
 * Record an independent review verdict (`pass | revise | reject`).
 * Rejects self-review by the bot that owns the item.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ requireItem: any, getReview: any, getActiveReview: any, persistItemMeta: any }} helpers
 * @param {any} command
 * @param {any} principal
 * @param {number} now
 */
export function recordReviewVerdictInTx(db, helpers, command, principal, now) {
  const verdict = typeof command?.verdict === 'string' ? command.verdict.trim().toLowerCase() : '';
  if (!VALID_VERDICTS.has(verdict)) {
    throw new BotItemError('invalid_argument', `verdict must be pass, revise, or reject (got ${String(command?.verdict)})`);
  }
  const item = helpers.requireItem(command.uid ?? command.id);
  if (principal.isBot && principal.botId === item.ownerBotId) {
    throw new BotItemError('self_review_forbidden', 'A bot cannot record an independent review verdict on its own item');
  }
  const review = command.reviewUid
    ? helpers.getReview(command.reviewUid)
    : helpers.getActiveReview(item.uid);
  if (!review) throw new BotItemError('not_found', 'Active review not found for verdict');
  if (review.itemUid !== item.uid) {
    throw new BotItemError('review_candidate_mismatch', 'Review does not belong to the specified item');
  }
  const summary = normalizeOptionalText(command.summary ?? command.note, 'summary', ITEM_LIMITS.note);
  const tx = createTxContext(db, item.uid);
  tx.append('review', principal.actor, {
    action: 'verdict',
    reviewUid: review.reviewUid,
    verdict,
    requireClaim: command.requireClaim === true,
    reviewerBotId: principal.botId ?? null,
    ...(summary ? { summary } : {}),
  }, null, now);
  const next = itemMutableState(item);
  if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
  helpers.persistItemMeta(item, next, tx, now);
  return {
    item: helpers.requireItem(item.uid),
    review: helpers.getReview(review.reviewUid),
    verdict: { reviewUid: review.reviewUid, verdict, requireClaim: command.requireClaim === true, summary },
    events: tx.events,
    closeEvents: [],
  };
}

/**
 * Explicitly acknowledge / claim a passing verdict, or explicitly override a
 * blocking `revise` / `reject` verdict with `overrideBlocking: true`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ requireItem: any, getReview: any, getActiveReview: any, persistItemMeta: any }} helpers
 * @param {any} command
 * @param {any} principal
 * @param {number} now
 */
export function claimReviewVerdictInTx(db, helpers, command, principal, now) {
  if (!principal?.isTrustedHostOrOwner) {
    throw new BotItemError('forbidden', 'Only the owner or trusted host can claim or override a review verdict');
  }
  const item = helpers.requireItem(command.uid ?? command.id);
  const review = command.reviewUid
    ? helpers.getReview(command.reviewUid)
    : helpers.getActiveReview(item.uid);
  if (!review) throw new BotItemError('not_found', 'Active review not found to claim verdict');
  if (review.itemUid !== item.uid) {
    throw new BotItemError('review_candidate_mismatch', 'Review does not belong to the specified item');
  }
  const latest = /** @type {any} */ (getLatestReviewVerdict(db, item.uid, review.reviewUid));
  const isBlocking = Boolean(latest && latest.action === 'verdict' && (latest.verdict === 'revise' || latest.verdict === 'reject'));
  if (isBlocking && command.overrideBlocking !== true) {
    throw new BotItemError(
      'review_verdict_blocking',
      'Cannot claim a blocking revise/reject verdict without explicit overrideBlocking: true',
      { reviewUid: review.reviewUid, verdict: latest.verdict, summary: latest.summary ?? null },
    );
  }
  const note = normalizeOptionalText(command.note ?? command.reason, 'note', ITEM_LIMITS.note);
  const tx = createTxContext(db, item.uid);
  tx.append('review', principal.actor, {
    action: isBlocking ? 'verdict_overridden' : 'verdict_claimed',
    reviewUid: review.reviewUid,
    ...(isBlocking ? { previousVerdict: latest.verdict, overrideBlocking: true } : {}),
    ...(note ? { note } : {}),
  }, null, now);
  const next = itemMutableState(item);
  if (shouldRefreshActivity(principal.actor)) next.lastActivityAt = now;
  helpers.persistItemMeta(item, next, tx, now);
  return {
    item: helpers.requireItem(item.uid),
    review: helpers.getReview(review.reviewUid),
    claimed: true,
    overridden: isBlocking,
    events: tx.events,
    closeEvents: [],
  };
}
