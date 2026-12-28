/**
 * Boundary `lease_epoch` Fencing Guard for WhaleIsle Bots (`bot_placement_fences`
 * and `bot_fenced_cron_claims`).
 *
 * Enforces single-active-writer semantics at every real write/execution boundary:
 * - Blocks writes & executions when a bot placement is frozen, retired, or behind `lease_epoch`
 *   with canonical G1 error code `STALE_LEASE_EPOCH` (`status: 409`).
 * - Persists durable freeze / retire / unfreeze-if-aborted / activate state across restarts.
 * - Deduplicates scheduled cron slots across epochs via stable `(bot_id, automation_id, slot_at)`.
 */
import crypto from 'node:crypto';

/**
 * Run `fn` atomically inside a SQLite transaction/savepoint without importing
 * `db.js` (keeping `node:sqlite` lazy-loaded until `/dsh-bots/*` is accessed).
 * @template T
 * @param {any} db
 * @param {() => T} fn
 * @returns {T}
 */
export function withTransaction(db, fn) {
  if (typeof db?.transaction === 'function') {
    return db.transaction(fn);
  }
  const sp = `fg_${crypto.randomBytes(4).toString('hex')}`;
  db.exec(`SAVEPOINT ${sp}`);
  try {
    const out = fn();
    db.exec(`RELEASE SAVEPOINT ${sp}`);
    return out;
  } catch (err) {
    try { db.exec(`ROLLBACK TO SAVEPOINT ${sp}`); } catch { /* ignore savepoint rollback error */ }
    try { db.exec(`RELEASE SAVEPOINT ${sp}`); } catch { /* ignore savepoint release error */ }
    throw err;
  }
}

export const STALE_LEASE_EPOCH = 'STALE_LEASE_EPOCH';

export class BotLeaseFencingError extends Error {
  /**
   * @param {string} message
   * @param {Record<string, any>} [data]
   * @param {string} [code]
   */
  constructor(message, data = undefined, code = STALE_LEASE_EPOCH) {
    super(message);
    this.name = 'BotLeaseFencingError';
    this.code = code;
    this.status = 409;
    if (data !== undefined) this.data = data;
  }
}

/** @param {unknown} value */
function cleanStr(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {unknown} value @param {string} label */
function requirePositiveEpoch(value, label) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) {
    throw new BotLeaseFencingError(`${label} must be a positive integer`, { [label]: value }, 'invalid_argument');
  }
  return n;
}

/** @param {any} db @param {string} tableName */
function hasTable(db, tableName) {
  if (!db || typeof db.prepare !== 'function') return false;
  try {
    const row = db.prepare(
      "SELECT 1 AS ok FROM sqlite_schema WHERE type = 'table' AND name = ?",
    ).get(tableName);
    return Boolean(row?.ok);
  } catch {
    return false;
  }
}

/** @param {any} row */
function mapFenceRow(row) {
  if (!row) return null;
  const retired = Number(row.retired ?? 0) === 1;
  const frozenOperationId = row.frozen_operation_id ?? null;
  return {
    botId: String(row.bot_id),
    activeHostKind: String(row.active_host_kind || 'local'),
    activeHostId: String(row.active_host_id || 'local'),
    targetInstanceId: row.target_instance_id ?? null,
    leaseEpoch: Number(row.lease_epoch ?? 1),
    frozenOperationId,
    retired,
    currentRootDigest: row.current_root_digest ?? null,
    snapshotRevision: Number(row.snapshot_revision ?? 1),
    hostState: retired ? 'retired' : (frozenOperationId ? 'frozen' : 'active'),
    updatedAt: Number(row.updated_at ?? 0),
  };
}

/** @param {string} botId */
export function defaultFence(botId) {
  return {
    botId: String(botId),
    activeHostKind: 'local',
    activeHostId: 'local',
    targetInstanceId: null,
    leaseEpoch: 1,
    frozenOperationId: null,
    retired: false,
    currentRootDigest: null,
    snapshotRevision: 1,
    hostState: 'active',
    updatedAt: 0,
  };
}

/**
 * Read persisted placement fence for `botId`, or `null` if no explicit fence row exists.
 * @param {any} db
 * @param {string} botId
 */
export function getBotPlacementFence(db, botId) {
  const cleanBotId = cleanStr(botId);
  if (!cleanBotId || !hasTable(db, 'bot_placement_fences')) return null;
  const row = db.prepare('SELECT * FROM bot_placement_fences WHERE bot_id = ?').get(cleanBotId);
  return mapFenceRow(row);
}

/**
 * Resolve `{ placementEpoch, snapshotRevision }` metadata for read RPC responses.
 * @param {any} db
 * @param {string | null} [botId]
 * @returns {{ placementEpoch: number, snapshotRevision: number }}
 */
export function getBotPlacementMeta(db, botId = null) {
  if (!hasTable(db, 'bot_placement_fences')) {
    return { placementEpoch: 1, snapshotRevision: 1 };
  }
  const cleanBotId = cleanStr(botId);
  if (cleanBotId) {
    const fence = getBotPlacementFence(db, cleanBotId);
    return {
      placementEpoch: fence?.leaseEpoch ?? 1,
      snapshotRevision: fence?.snapshotRevision ?? 1,
    };
  }
  const agg = db.prepare(
    'SELECT coalesce(max(lease_epoch), 1) AS max_epoch, coalesce(max(snapshot_revision), 1) AS max_rev FROM bot_placement_fences',
  ).get();
  return {
    placementEpoch: Number(agg?.max_epoch ?? 1),
    snapshotRevision: Number(agg?.max_rev ?? 1),
  };
}

/**
 * Return the set of `botId`s currently frozen or retired on this host.
 * Used during startup recovery so old-epoch bots are never replayed.
 * @param {any} db
 * @returns {Set<string>}
 */
export function listFencedBotIds(db) {
  /** @type {Set<string>} */
  const out = new Set();
  if (!hasTable(db, 'bot_placement_fences')) return out;
  const rows = db.prepare(
    'SELECT bot_id FROM bot_placement_fences WHERE retired = 1 OR frozen_operation_id IS NOT NULL',
  ).all();
  for (const row of rows) {
    if (row?.bot_id) out.add(String(row.bot_id));
  }
  return out;
}

/**
 * Non-throwing boundary check: returns whether `botId` is writable/executable on this host
 * at optional `expectedEpoch`.
 * @param {any} db
 * @param {string | null | undefined} botId
 * @param {number | string | null | undefined} [expectedEpoch]
 */
export function isBotPlacementWritable(db, botId, expectedEpoch = undefined) {
  const cleanBotId = cleanStr(botId);
  if (!cleanBotId || !db || !hasTable(db, 'bot_placement_fences')) {
    return { allowed: true, fence: cleanBotId ? defaultFence(cleanBotId) : null };
  }
  const persisted = getBotPlacementFence(db, cleanBotId);
  const effective = persisted ?? defaultFence(cleanBotId);
  if (effective.retired) {
    return { allowed: false, code: STALE_LEASE_EPOCH, reason: 'bot_retired', fence: effective };
  }
  if (effective.frozenOperationId) {
    return { allowed: false, code: STALE_LEASE_EPOCH, reason: 'bot_frozen', fence: effective };
  }
  if (expectedEpoch !== undefined && expectedEpoch !== null && expectedEpoch !== '') {
    const exp = Number(expectedEpoch);
    if (!Number.isInteger(exp) || exp < 1 || exp < effective.leaseEpoch) {
      return { allowed: false, code: STALE_LEASE_EPOCH, reason: 'stale_lease_epoch', fence: effective };
    }
  }
  return { allowed: true, fence: effective };
}

/** @param {any} fence */
function resolveFenceHostState(fence) {
  if (fence?.hostState) return fence.hostState;
  if (fence?.retired) return 'retired';
  return fence?.frozenOperationId ? 'frozen' : 'active';
}

/** @param {string} botId @param {string} reason @param {any} fence @param {any} expectedEpoch */
function buildStaleLeaseErrorData(botId, reason, fence, expectedEpoch) {
  const epoch = fence?.leaseEpoch ?? 1;
  return {
    botId: String(botId),
    reason,
    currentEpoch: epoch,
    authoritativeEpoch: epoch,
    expectedEpoch: expectedEpoch ?? null,
    activeHostKind: fence?.activeHostKind ?? 'local',
    activeHostId: fence?.activeHostId ?? 'local',
    hostState: resolveFenceHostState(fence),
    frozenOperationId: fence?.frozenOperationId ?? null,
    retired: Boolean(fence?.retired),
    snapshotRevision: fence?.snapshotRevision ?? 1,
    placement: fence,
  };
}

/**
 * Assert that `botId` currently holds an active, unfrozen, unretired lease on this host
 * and (if provided) `expectedEpoch >= current.leaseEpoch`. Throws `STALE_LEASE_EPOCH` otherwise.
 * @param {any} db
 * @param {string} botId
 * @param {number | string | null | undefined} [expectedEpoch]
 */
export function assertBotLeaseActive(db, botId, expectedEpoch = undefined) {
  const verdict = isBotPlacementWritable(db, botId, expectedEpoch);
  if (verdict.allowed) return verdict.fence;
  const fence = verdict.fence;
  const reason = verdict.reason || 'stale_lease_epoch';
  const epoch = fence?.leaseEpoch ?? 1;
  const detail = reason === 'bot_retired'
    ? `Bot ${botId} placement is retired on this host (epoch ${epoch})`
    : (reason === 'bot_frozen'
      ? `Bot ${botId} placement is frozen by switch operation ${fence?.frozenOperationId}`
      : `Stale lease epoch for bot ${botId}: expected >= ${epoch}, got ${String(expectedEpoch)}`);
  throw new BotLeaseFencingError(detail, buildStaleLeaseErrorData(botId, reason, fence, expectedEpoch));
}

/** @param {any} db @param {Record<string, any>} row */
function upsertFenceRow(db, row) {
  db.prepare(`
    INSERT INTO bot_placement_fences (
      bot_id, active_host_kind, active_host_id, target_instance_id,
      lease_epoch, frozen_operation_id, retired, current_root_digest,
      snapshot_revision, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(bot_id) DO UPDATE SET
      active_host_kind = excluded.active_host_kind,
      active_host_id = excluded.active_host_id,
      target_instance_id = excluded.target_instance_id,
      lease_epoch = excluded.lease_epoch,
      frozen_operation_id = excluded.frozen_operation_id,
      retired = excluded.retired,
      current_root_digest = excluded.current_root_digest,
      snapshot_revision = excluded.snapshot_revision,
      updated_at = excluded.updated_at
  `).run(
    row.botId,
    row.activeHostKind,
    row.activeHostId,
    row.targetInstanceId,
    row.leaseEpoch,
    row.frozenOperationId,
    row.retired,
    row.currentRootDigest,
    row.snapshotRevision,
    row.updatedAt,
  );
}

/** @param {any} existing @param {string} cleanBotId @param {string} cleanOpId @param {number} epoch */
function assertFreezePreconditions(existing, cleanBotId, cleanOpId, epoch) {
  if (existing?.retired) {
    throw new BotLeaseFencingError(`Bot ${cleanBotId} is already retired at epoch ${existing.leaseEpoch}`, {
      botId: cleanBotId,
      currentEpoch: existing.leaseEpoch,
      operationId: cleanOpId,
    });
  }
  if (existing && epoch < existing.leaseEpoch) {
    throw new BotLeaseFencingError(`Cannot freeze bot ${cleanBotId} at stale epoch ${epoch} (current ${existing.leaseEpoch})`, {
      botId: cleanBotId,
      currentEpoch: existing.leaseEpoch,
      sourceEpoch: epoch,
    });
  }
  if (existing?.frozenOperationId && existing.frozenOperationId !== cleanOpId) {
    throw new BotLeaseFencingError(`Bot ${cleanBotId} is already frozen by operation ${existing.frozenOperationId}`, {
      botId: cleanBotId,
      frozenOperationId: existing.frozenOperationId,
      operationId: cleanOpId,
    });
  }
}

/**
 * Durably freeze a bot on the source host before sealing/switching.
 * Idempotent for the same `(operationId, sourceEpoch)`.
 * @param {any} db
 * @param {string} botId
 * @param {string} operationId
 * @param {number} sourceEpoch
 * @param {number} [now]
 */
export function freezeBotForSwitch(db, botId, operationId, sourceEpoch, now = Date.now()) {
  const cleanBotId = cleanStr(botId);
  const cleanOpId = cleanStr(operationId);
  if (!cleanBotId || !cleanOpId) {
    throw new BotLeaseFencingError('botId and operationId are required to freeze bot', { botId, operationId }, 'invalid_argument');
  }
  const epoch = requirePositiveEpoch(sourceEpoch, 'sourceEpoch');
  return withTransaction(db, () => {
    const existing = getBotPlacementFence(db, cleanBotId);
    assertFreezePreconditions(existing, cleanBotId, cleanOpId, epoch);
    if (existing && existing.frozenOperationId === cleanOpId && existing.leaseEpoch === epoch) {
      return existing;
    }
    upsertFenceRow(db, {
      botId: cleanBotId,
      activeHostKind: existing?.activeHostKind ?? 'local',
      activeHostId: existing?.activeHostId ?? 'local',
      targetInstanceId: existing?.targetInstanceId ?? null,
      leaseEpoch: Math.max(existing?.leaseEpoch ?? 1, epoch),
      frozenOperationId: cleanOpId,
      retired: 0,
      currentRootDigest: existing?.currentRootDigest ?? null,
      snapshotRevision: (existing?.snapshotRevision ?? 0) + 1,
      updatedAt: now,
    });
    return getBotPlacementFence(db, cleanBotId);
  });
}

/**
 * Permanently retire a source host placement after control-plane switch commit.
 * @param {any} db
 * @param {string} botId
 * @param {string} operationId
 * @param {number} nextEpoch
 * @param {number | { now?: number, activeHostKind?: string | null, activeHostId?: string | null, targetInstanceId?: string | null }} [nowOrOptions]
 */
export function retireBotAfterSwitch(db, botId, operationId, nextEpoch, nowOrOptions = Date.now()) {
  const cleanBotId = cleanStr(botId);
  const cleanOpId = cleanStr(operationId);
  if (!cleanBotId || !cleanOpId) {
    throw new BotLeaseFencingError('botId and operationId are required to retire bot', { botId, operationId }, 'invalid_argument');
  }
  const opts = typeof nowOrOptions === 'object' && nowOrOptions !== null ? nowOrOptions : { now: nowOrOptions };
  const now = Number.isFinite(opts.now) ? Number(opts.now) : Date.now();
  const epoch = requirePositiveEpoch(nextEpoch, 'nextEpoch');
  return withTransaction(db, () => {
    const existing = getBotPlacementFence(db, cleanBotId);
    if (existing && epoch < existing.leaseEpoch) {
      throw new BotLeaseFencingError(`Cannot retire bot ${cleanBotId} to older epoch ${epoch} (current ${existing.leaseEpoch})`, {
        botId: cleanBotId,
        currentEpoch: existing.leaseEpoch,
        nextEpoch: epoch,
      });
    }
    const nextRev = (existing?.snapshotRevision ?? 0) + 1;
    const nextHostKind = cleanStr(opts.activeHostKind) || existing?.activeHostKind || 'local';
    const nextHostId = cleanStr(opts.activeHostId) || existing?.activeHostId || 'local';
    const nextInstanceId = cleanStr(opts.targetInstanceId) || existing?.targetInstanceId || null;
    db.prepare(`
      INSERT INTO bot_placement_fences (
        bot_id, active_host_kind, active_host_id, target_instance_id,
        lease_epoch, frozen_operation_id, retired, current_root_digest,
        snapshot_revision, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
      ON CONFLICT(bot_id) DO UPDATE SET
        active_host_kind = excluded.active_host_kind,
        active_host_id = excluded.active_host_id,
        target_instance_id = excluded.target_instance_id,
        lease_epoch = excluded.lease_epoch,
        frozen_operation_id = excluded.frozen_operation_id,
        retired = 1,
        snapshot_revision = excluded.snapshot_revision,
        updated_at = excluded.updated_at
    `).run(
      cleanBotId,
      nextHostKind,
      nextHostId,
      nextInstanceId,
      Math.max(existing?.leaseEpoch ?? 1, epoch),
      cleanOpId,
      existing?.currentRootDigest ?? null,
      nextRev,
      now,
    );
    return getBotPlacementFence(db, cleanBotId);
  });
}

/**
 * Unfreeze a bot ONLY when the control plane confirmed `ABORTED` for the exact
 * `(operationId, sourceEpoch)` and the placement has NOT been retired.
 * @param {any} db
 * @param {string} botId
 * @param {string} operationId
 * @param {number} sourceEpoch
 * @param {number} [now]
 */
export function unfreezeBotIfAborted(db, botId, operationId, sourceEpoch, now = Date.now()) {
  const cleanBotId = cleanStr(botId);
  const cleanOpId = cleanStr(operationId);
  const epoch = Number(sourceEpoch);
  if (!cleanBotId || !cleanOpId || !Number.isInteger(epoch) || epoch < 1) {
    return { unfrozen: false, fence: cleanBotId ? getBotPlacementFence(db, cleanBotId) : null };
  }
  return withTransaction(db, () => {
    const existing = getBotPlacementFence(db, cleanBotId);
    if (!existing || existing.retired || existing.frozenOperationId !== cleanOpId || existing.leaseEpoch !== epoch) {
      return { unfrozen: false, fence: existing };
    }
    const nextRev = existing.snapshotRevision + 1;
    db.prepare(`
      UPDATE bot_placement_fences
      SET frozen_operation_id = NULL, snapshot_revision = ?, updated_at = ?
      WHERE bot_id = ? AND retired = 0 AND frozen_operation_id = ? AND lease_epoch = ?
    `).run(nextRev, now, cleanBotId, cleanOpId, epoch);
    return { unfrozen: true, fence: getBotPlacementFence(db, cleanBotId) };
  });
}

/** @param {unknown} incoming @param {string | null | undefined} fallback */
function pickOptionalStr(incoming, fallback) {
  if (incoming !== undefined) return cleanStr(incoming) || null;
  return fallback ?? null;
}

/** @param {any} existing @param {any} placement @param {string} botId @param {number} leaseEpoch @param {number} now */
function buildActivatedFenceRow(existing, placement, botId, leaseEpoch, now) {
  const prevRev = existing?.snapshotRevision ?? 0;
  const requestedRev = Number(placement.snapshotRevision);
  const nextRev = Number.isInteger(requestedRev) && requestedRev > prevRev ? requestedRev : prevRev + 1;
  return {
    botId,
    activeHostKind: cleanStr(placement.activeHostKind) || existing?.activeHostKind || 'local',
    activeHostId: cleanStr(placement.activeHostId) || existing?.activeHostId || 'local',
    targetInstanceId: pickOptionalStr(placement.targetInstanceId, existing?.targetInstanceId),
    leaseEpoch,
    frozenOperationId: placement.frozenOperationId ? cleanStr(placement.frozenOperationId) : null,
    retired: placement.retired === true ? 1 : 0,
    currentRootDigest: pickOptionalStr(placement.currentRootDigest, existing?.currentRootDigest),
    snapshotRevision: nextRev,
    updatedAt: now,
  };
}

/**
 * Activate (or update) a bot's authoritative placement on this host at `placement.leaseEpoch`.
 * Rejects monotonic epoch regression (`STALE_LEASE_EPOCH`).
 * @param {any} db
 * @param {string} botId
 * @param {{
 *   activeHostKind?: string,
 *   activeHostId?: string,
 *   targetInstanceId?: string | null,
 *   leaseEpoch: number,
 *   currentRootDigest?: string | null,
 *   snapshotRevision?: number,
 *   frozenOperationId?: string | null,
 *   retired?: boolean,
 * }} placement
 * @param {number} [now]
 */
export function activateBotPlacement(db, botId, placement, now = Date.now()) {
  const cleanBotId = cleanStr(botId);
  if (!cleanBotId || !placement || typeof placement !== 'object') {
    throw new BotLeaseFencingError('botId and placement object are required', { botId }, 'invalid_argument');
  }
  const leaseEpoch = requirePositiveEpoch(placement.leaseEpoch, 'leaseEpoch');
  return withTransaction(db, () => {
    const existing = getBotPlacementFence(db, cleanBotId);
    if (existing && leaseEpoch < existing.leaseEpoch) {
      throw new BotLeaseFencingError(
        `Cannot activate bot ${cleanBotId} at stale epoch ${leaseEpoch} (current ${existing.leaseEpoch})`,
        { botId: cleanBotId, currentEpoch: existing.leaseEpoch, leaseEpoch },
      );
    }
    upsertFenceRow(db, buildActivatedFenceRow(existing, placement, cleanBotId, leaseEpoch, now));
    return getBotPlacementFence(db, cleanBotId);
  });
}

/**
 * Atomically check active lease epoch AND claim a cross-epoch stable cron slot
 * keyed by `(bot_id, automation_id, slot_at)`.
 * Even if `lease_epoch` advances (e.g. local epoch 1 -> cloud epoch 2), the same
 * `(bot_id, automation_id, slot_at)` slot is admitted at most once.
 *
 * @param {any} db
 * @param {{
 *   botId: string,
 *   automationId: string,
 *   slotAt: number,
 *   leaseEpoch?: number | null,
 *   claimId?: string,
 *   now?: number,
 * }} input
 */
export function claimFencedCronSlot(db, input) {
  const botId = cleanStr(input?.botId);
  const automationId = cleanStr(input?.automationId);
  const slotAt = Number(input?.slotAt);
  const now = Number.isFinite(input?.now) ? Number(input.now) : Date.now();
  if (!botId || !automationId || !Number.isFinite(slotAt)) {
    throw new BotLeaseFencingError('botId, automationId, and finite slotAt are required', { botId, automationId, slotAt }, 'invalid_argument');
  }
  const normalizedSlotAt = Math.trunc(slotAt);
  const claimId = cleanStr(input?.claimId) || crypto.randomUUID();

  return withTransaction(db, () => {
    const fence = assertBotLeaseActive(db, botId, input?.leaseEpoch);
    if (!hasTable(db, 'bot_fenced_cron_claims')) {
      return {
        allowed: true,
        duplicate: false,
        claim: { botId, automationId, slotAt: normalizedSlotAt, leaseEpoch: fence?.leaseEpoch ?? 1, claimId, claimedAt: now },
      };
    }
    const existing = db.prepare(
      'SELECT * FROM bot_fenced_cron_claims WHERE bot_id = ? AND automation_id = ? AND slot_at = ?',
    ).get(botId, automationId, normalizedSlotAt);
    if (existing) {
      return {
        allowed: false,
        duplicate: true,
        existing: {
          botId: String(existing.bot_id),
          automationId: String(existing.automation_id),
          slotAt: Number(existing.slot_at),
          leaseEpoch: Number(existing.lease_epoch),
          claimId: String(existing.claim_id),
          claimedAt: Number(existing.claimed_at),
        },
      };
    }
    const effectiveEpoch = Number.isInteger(Number(input?.leaseEpoch)) && Number(input?.leaseEpoch) >= (fence?.leaseEpoch ?? 1)
      ? Number(input?.leaseEpoch)
      : (fence?.leaseEpoch ?? 1);
    db.prepare(`
      INSERT INTO bot_fenced_cron_claims (bot_id, automation_id, slot_at, lease_epoch, claim_id, claimed_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(botId, automationId, normalizedSlotAt, effectiveEpoch, claimId, now);
    return {
      allowed: true,
      duplicate: false,
      claim: { botId, automationId, slotAt: normalizedSlotAt, leaseEpoch: effectiveEpoch, claimId, claimedAt: now },
    };
  });
}

/**
 * Helper for `automations-service.js`: enforce active lease + cross-epoch slot deduplication,
 * returning a duplicate claim result object when the slot was already claimed in any epoch.
 * @param {any} db
 * @param {{ botId: string, automationId: string, slotAt: number, leaseEpoch?: number | null, claimId: string, now: number }} input
 */
export function checkFencedAutomationSlot(db, input) {
  if (!db) return null;
  const fenced = claimFencedCronSlot(db, input);
  if (fenced.allowed || !fenced.duplicate) return null;
  return {
    claimed: false,
    duplicate: true,
    crossEpochDuplicate: true,
    claim: {
      claimId: fenced.existing?.claimId ?? input.claimId,
      automationId: input.automationId,
      botId: input.botId,
      slotAt: Math.trunc(input.slotAt),
      leaseEpoch: fenced.existing?.leaseEpoch ?? 1,
    },
  };
}

export {
  APPROVAL_ACTION_DIGEST_MISMATCH,
  APPROVAL_ALREADY_CONSUMED,
  APPROVAL_EXPIRED,
  ConnectionRevocationRegistry,
  GROUP_DELIVERY_DUPLICATE,
  STANDING_GRANT_REVOKED,
  exportWakeScheduleIndex,
  verifyExecutionAuthorization,
} from './resident-fencing.js';
