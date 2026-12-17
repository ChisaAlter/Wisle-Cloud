/**
 * Startup boot metadata (`boot_epoch`, `local_node_id`) and crash-recovery
 * reconciliation for hanging `publishing` reviews in `bots.db`.
 */
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { GIT_HARDENED_ARGS, sanitizeGitEnv } from 'dsh-shared/git-worktree';

/** @param {string | null | undefined} targetKey */
export function parsePublishTargetKey(targetKey) {
  const raw = String(targetKey ?? '').trim();
  if (!raw) return null;
  const idx = raw.lastIndexOf('::');
  if (idx <= 0 || idx >= raw.length - 2) return null;
  const repoRoot = raw.slice(0, idx).trim();
  const targetRef = raw.slice(idx + 2).trim();
  if (!repoRoot || !targetRef) return null;
  return { repoRoot, targetRef };
}

/**
 * Default synchronous Git target OID probe for startup reconciliation.
 * @param {any} review
 */
export function defaultResolveTargetOid(review) {
  const parsed = parsePublishTargetKey(review?.target_key ?? review?.targetKey);
  if (!parsed || !fs.existsSync(parsed.repoRoot)) {
    return { resolved: false, actualOid: null, isAncestor: false, error: 'target_repo_unavailable' };
  }
  const hardenedPrefix = [...GIT_HARDENED_ARGS, '-c', 'protocol.ext.allow=never'];
  const env = sanitizeGitEnv();
  try {
    const actualOid = execFileSync(
      'git',
      [...hardenedPrefix, 'rev-parse', '--verify', '--end-of-options', `${parsed.targetRef}^{commit}`],
      { cwd: parsed.repoRoot, env, encoding: 'utf8', timeout: 10_000, windowsHide: true },
    ).trim();
    let isAncestor = false;
    const candidateOid = String(review?.candidate_oid ?? review?.candidateOid ?? '').trim();
    if (actualOid && candidateOid) {
      if (actualOid === candidateOid) {
        isAncestor = true;
      } else {
        try {
          execFileSync(
            'git',
            [...hardenedPrefix, 'merge-base', '--is-ancestor', '--end-of-options', candidateOid, actualOid],
            { cwd: parsed.repoRoot, env, encoding: 'utf8', timeout: 10_000, windowsHide: true },
          );
          isAncestor = true;
        } catch {
          isAncestor = false;
        }
      }
    }
    return { resolved: Boolean(actualOid), actualOid: actualOid || null, isAncestor, error: null };
  } catch (err) {
    return {
      resolved: false,
      actualOid: null,
      isAncestor: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Initialize or read permanent `local_node_id` and record this process's unique `boot_epoch`.
 * Must be invoked inside an active `BEGIN IMMEDIATE` transaction after migrations reach v6.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} [explicitBootEpoch]
 */
export function initHostBootMetaInTx(db, explicitBootEpoch) {
  const existingNode = db.prepare("SELECT value FROM bot_host_meta WHERE key = 'local_node_id'").get();
  const localNodeId = typeof existingNode?.value === 'string' && existingNode.value.trim()
    ? existingNode.value.trim()
    : crypto.randomUUID();
  if (!existingNode?.value) {
    db.prepare("INSERT OR REPLACE INTO bot_host_meta (key, value) VALUES ('local_node_id', ?)").run(localNodeId);
  }
  const bootEpoch = typeof explicitBootEpoch === 'string' && explicitBootEpoch.trim()
    ? explicitBootEpoch.trim()
    : `boot-${process.pid}-${Date.now()}-${crypto.randomUUID()}`;
  db.prepare("INSERT OR REPLACE INTO bot_host_meta (key, value) VALUES ('boot_epoch', ?)").run(bootEpoch);
  return { localNodeId, bootEpoch };
}

/**
 * Read current `local_node_id` and `boot_epoch` from `bot_host_meta`.
 * @param {import('node:sqlite').DatabaseSync} db
 */
export function readHostBootMeta(db) {
  try {
    const rows = db.prepare("SELECT key, value FROM bot_host_meta WHERE key IN ('local_node_id', 'boot_epoch')").all();
    /** @type {Record<string, string>} */
    const map = {};
    for (const row of rows) map[String(row.key)] = String(row.value);
    return {
      localNodeId: map.local_node_id ?? null,
      bootEpoch: map.boot_epoch ?? null,
    };
  } catch {
    return { localNodeId: null, bootEpoch: null };
  }
}

/** @param {import('node:sqlite').DatabaseSync} db @param {any} item @param {number} nextVersion @param {string} reviewUid @param {number} now */
function enqueueReconciledJournalOutbox(db, item, nextVersion, reviewUid, now) {
  const linkRows = db.prepare('SELECT kind, ref, meta FROM bot_item_links WHERE item_uid = ?').all(item.uid);
  const links = linkRows.map((row) => ({
    kind: row.kind,
    ref: row.ref,
    ...(row.meta ? { meta: JSON.parse(String(row.meta)) } : {}),
  }));
  const payload = {
    uid: item.uid,
    number: item.number,
    ownerBotId: item.owner_bot_id,
    title: item.title,
    status: 'done',
    closeNote: item.close_note ?? 'Reconciled settled publish on startup',
    closedAt: now,
    version: nextVersion,
    acceptedReviewUid: reviewUid,
    links,
  };
  db.prepare(`
    INSERT OR IGNORE INTO bot_journal_outbox (
      bot_id, item_uid, terminal_version, event_type, payload_json, created_at, projected_at
    ) VALUES (?, ?, ?, 'item_done', ?, ?, NULL)
  `).run(item.owner_bot_id, item.uid, nextVersion, JSON.stringify(payload), now);
}

/** @param {import('node:sqlite').DatabaseSync} db @param {any} review @param {string} actualOid @param {number} now */
function settlePublishingReviewInTx(db, review, actualOid, now) {
  db.prepare("UPDATE bot_item_reviews SET phase = 'settled', updated_at = ? WHERE review_uid = ? AND phase = 'publishing'")
    .run(now, review.review_uid);
  const item = db.prepare('SELECT * FROM bot_items WHERE uid = ?').get(review.item_uid);
  if (!item || item.status === 'done' || item.status === 'canceled') {
    return { reviewUid: review.review_uid, itemUid: review.item_uid, outcome: 'settled', actualOid };
  }
  const actor = JSON.stringify({ kind: 'orca', why: 'startup_reconcile' });
  const evData = JSON.stringify({
    from: item.status,
    to: 'done',
    cause: 'startup_publish_reconciled',
    reviewUid: review.review_uid,
    actualOid,
  });
  const evInfo = db.prepare(`
    INSERT INTO bot_item_events (item_uid, kind, actor, data, mail, action, created_at)
    VALUES (?, 'status', ?, ?, NULL, 0, ?)
  `).run(item.uid, actor, evData, now);
  const evId = Number(evInfo.lastInsertRowid);
  db.prepare('UPDATE bot_item_events SET action = ? WHERE id = ?').run(evId, evId);
  const nextVersion = Number(item.version ?? 0) + 1;
  db.prepare(`
    UPDATE bot_items
    SET status = 'done',
        accepted_review_uid = ?,
        closed_at = coalesce(closed_at, ?),
        close_note = coalesce(close_note, 'Reconciled settled publish on startup'),
        version = ?,
        last_event_id = ?,
        others_last_event_id = max(others_last_event_id, ?),
        updated_at = ?
    WHERE uid = ?
  `).run(review.review_uid, now, nextVersion, evId, evId, now, item.uid);
  db.prepare("UPDATE bot_item_events SET mail = 'sent' WHERE item_uid = ? AND mail = 'owed'").run(item.uid);
  enqueueReconciledJournalOutbox(db, item, nextVersion, review.review_uid, now);
  return { reviewUid: review.review_uid, itemUid: review.item_uid, outcome: 'settled', actualOid };
}

/** @param {import('node:sqlite').DatabaseSync} db @param {any} review @param {string} nextPhase @param {string} reason @param {string | null} actualOid @param {number} now */
function revertPublishingReviewInTx(db, review, nextPhase, reason, actualOid, now) {
  db.prepare('UPDATE bot_item_reviews SET phase = ?, updated_at = ? WHERE review_uid = ? AND phase = \'publishing\'')
    .run(nextPhase, now, review.review_uid);
  const item = db.prepare('SELECT * FROM bot_items WHERE uid = ?').get(review.item_uid);
  if (item && item.status !== 'done' && item.status !== 'canceled') {
    const actor = JSON.stringify({ kind: 'orca', why: 'startup_reconcile' });
    const evData = JSON.stringify({
      text: `Startup reconciliation moved publishing review ${review.review_uid} to ${nextPhase} (${reason}).`,
      reviewUid: review.review_uid,
      phase: nextPhase,
      reason,
      actualOid,
    });
    const evInfo = db.prepare(`
      INSERT INTO bot_item_events (item_uid, kind, actor, data, mail, action, created_at)
      VALUES (?, 'commented', ?, ?, NULL, 0, ?)
    `).run(item.uid, actor, evData, now);
    const evId = Number(evInfo.lastInsertRowid);
    db.prepare('UPDATE bot_item_events SET action = ? WHERE id = ?').run(evId, evId);
    db.prepare(`
      UPDATE bot_items
      SET version = version + 1,
          last_event_id = ?,
          others_last_event_id = max(others_last_event_id, ?),
          updated_at = ?
      WHERE uid = ?
    `).run(evId, evId, now, item.uid);
  }
  return { reviewUid: review.review_uid, itemUid: review.item_uid, outcome: nextPhase, reason, actualOid };
}

/** @param {Function} resolver @param {any} row */
function probeTargetOid(resolver, row) {
  let probe = null;
  try {
    probe = resolver(row);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  const actualOid = probe?.actualOid ? String(probe.actualOid).trim() : null;
  const resolved = Boolean(probe && probe.resolved !== false && (actualOid || probe.isAncestor === true));
  if (!resolved) return { ok: false, error: probe?.error ?? 'target_oid_unresolved' };
  return { ok: true, actualOid, isAncestor: probe.isAncestor === true };
}

/** @param {import('node:sqlite').DatabaseSync} db @param {any} row @param {{ actualOid: string | null, isAncestor: boolean }} probe @param {number} now */
function applyReconcileOutcome(db, row, probe, now) {
  const candidateOid = row.candidate_oid ? String(row.candidate_oid).trim() : null;
  const expectedOid = row.expected_oid ? String(row.expected_oid).trim() : null;
  const candidateLanded = Boolean(probe.isAncestor || (candidateOid && probe.actualOid === candidateOid));
  db.exec('BEGIN IMMEDIATE');
  try {
    let outcome;
    if (candidateLanded) {
      outcome = settlePublishingReviewInTx(db, row, probe.actualOid ?? candidateOid ?? '', now);
    } else if (expectedOid && probe.actualOid === expectedOid) {
      outcome = revertPublishingReviewInTx(db, row, 'approved', 'target_unchanged_retryable', probe.actualOid, now);
    } else {
      outcome = revertPublishingReviewInTx(db, row, 'rejected', 'target_oid_drifted', probe.actualOid, now);
    }
    db.exec('COMMIT');
    return outcome;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  }
}

/**
 * Reconcile all hanging `bot_item_reviews` rows stuck in `phase = 'publishing'`
 * against the actual target OID before opening normal writes.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{
 *   resolveTargetOid?: (review: any) => { resolved?: boolean, actualOid?: string | null, isAncestor?: boolean, error?: string | null } | null,
 *   now?: number,
 * }} [options]
 */
export function reconcilePublishingReviews(db, options = {}) {
  const now = Number.isFinite(options?.now) ? Number(options.now) : Date.now();
  const resolver = typeof options?.resolveTargetOid === 'function' ? options.resolveTargetOid : defaultResolveTargetOid;
  const hanging = db.prepare("SELECT * FROM bot_item_reviews WHERE phase = 'publishing' ORDER BY updated_at ASC").all();
  if (hanging.length === 0) return { complete: true, reconciled: [], unresolved: [] };

  /** @type {any[]} */
  const reconciled = [];
  /** @type {any[]} */
  const unresolved = [];

  for (const row of hanging) {
    const probe = probeTargetOid(resolver, row);
    if (!probe.ok) {
      unresolved.push({ reviewUid: row.review_uid, itemUid: row.item_uid, error: probe.error });
      continue;
    }
    reconciled.push(applyReconcileOutcome(db, row, /** @type {{ actualOid: string | null, isAncestor: boolean }} */ (probe), now));
  }
  return { complete: unresolved.length === 0, reconciled, unresolved };
}
