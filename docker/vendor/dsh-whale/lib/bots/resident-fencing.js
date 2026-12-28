/**
 * Phase 2 Resident Execution & Fencing helpers (G2 Contract):
 * - Rebuildable wake schedule index export (`exportWakeScheduleIndex`)
 * - Worker receipt `lease_epoch` fencing & idempotent persistence (`verifyWorkerReceiptLeaseEpoch`, `recordFencedWorkerReceipt`)
 * - Single-writer cross-host group delivery with monotonic `seq`, `deliveryId` dedupe & `targetEpoch` verification (`submitCrossHostGroupDelivery`, `listCrossHostGroupDeliveries`)
 * - Atomic execution authorization & approval consumption (`verifyExecutionAuthorization`)
 * - Live connection-level revocation registry (`ConnectionRevocationRegistry`)
 */
import crypto from 'node:crypto';
import {
  BotLeaseFencingError,
  STALE_LEASE_EPOCH,
  assertBotLeaseActive,
  getBotPlacementFence,
  withTransaction,
} from './fencing-guard.js';
import { sha256Hex } from './fs-home.js';

/** @param {unknown} value @returns {string} */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const rec = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(rec).filter((k) => rec[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`).join(',')}}`;
}

/** @param {string} a @param {string} b */
function sha256EqualHex(a, b) {
  const na = String(a || '').trim().toLowerCase();
  const nb = String(b || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(na) || !/^[0-9a-f]{64}$/.test(nb)) return false;
  return crypto.timingSafeEqual(Buffer.from(na, 'hex'), Buffer.from(nb, 'hex'));
}

/** @param {any} db @param {string} tableName */
function tableExists(db, tableName) {
  if (!db) return false;
  const row = db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?").get(tableName);
  return Boolean(row?.ok);
}

export const APPROVAL_ALREADY_CONSUMED = 'APPROVAL_ALREADY_CONSUMED';
export const APPROVAL_ACTION_DIGEST_MISMATCH = 'APPROVAL_ACTION_DIGEST_MISMATCH';
export const APPROVAL_EXPIRED = 'APPROVAL_EXPIRED';
export const STANDING_GRANT_REVOKED = 'STANDING_GRANT_REVOKED';
export const GROUP_DELIVERY_DUPLICATE = 'GROUP_DELIVERY_DUPLICATE';

/** @param {unknown} value @returns {string} */
function cleanStr(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {string} code @param {string} message @param {number} status @param {Record<string, any>} [data] */
function makeResidentError(code, message, status, data = undefined) {
  const err = new BotLeaseFencingError(message, data, code);
  err.status = status;
  return err;
}

/** @param {any} db */
function ensureResidentTables(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS bot_worker_fenced_receipts (
      dispatch_id TEXT PRIMARY KEY,
      bot_id TEXT NOT NULL,
      lease_epoch INTEGER NOT NULL,
      outcome TEXT NOT NULL,
      result_json TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_bot_worker_fenced_receipts_bot
      ON bot_worker_fenced_receipts(bot_id, lease_epoch, created_at DESC);

    CREATE TABLE IF NOT EXISTS bot_cross_host_group_deliveries (
      group_id TEXT NOT NULL,
      delivery_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      sender_bot_id TEXT NOT NULL,
      target_bot_id TEXT NOT NULL,
      target_epoch INTEGER NOT NULL,
      payload_digest TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'delivered',
      created_at INTEGER NOT NULL,
      PRIMARY KEY (group_id, delivery_id),
      UNIQUE (group_id, seq)
    );
    CREATE INDEX IF NOT EXISTS idx_bot_cross_host_group_deliveries_seq
      ON bot_cross_host_group_deliveries(group_id, seq ASC);

    CREATE TABLE IF NOT EXISTS bot_consumed_approvals (
      request_id TEXT PRIMARY KEY,
      bot_id TEXT,
      action_digest TEXT NOT NULL,
      lease_epoch INTEGER NOT NULL,
      consumed_at INTEGER NOT NULL
    );
  `);
}

/**
 * Export the lightweight, rebuildable wake schedule index from `bot_automations`
 * (automation definitions remain owned by Whale).
 *
 * @param {any} db
 * @param {string | null} [botId]
 * @returns {Array<{ botId: string, automationId: string, nextRunAtMs: number | null, enabled: boolean, definitionVersion: number, updatedAtMs: number }>}
 */
export function exportWakeScheduleIndex(db, botId = null) {
  if (!db || !tableExists(db, 'bot_automations')) return [];
  const cleanBot = cleanStr(botId);
  const rows = cleanBot
    ? db.prepare('SELECT id, bot_id, enabled, record, next_run_at, updated_at FROM bot_automations WHERE bot_id = ? ORDER BY coalesce(next_run_at, 9223372036854775807) ASC, id ASC').all(cleanBot)
    : db.prepare('SELECT id, bot_id, enabled, record, next_run_at, updated_at FROM bot_automations ORDER BY coalesce(next_run_at, 9223372036854775807) ASC, id ASC').all();

  return rows.map((/** @type {any} */ row) => {
    let parsed = null;
    try { parsed = JSON.parse(String(row.record ?? '{}')); } catch { parsed = null; }
    const explicitVer = Number(parsed?.definitionVersion);
    const updatedAtMs = Number(row.updated_at ?? 0);
    const definitionVersion = Number.isInteger(explicitVer) && explicitVer >= 1
      ? explicitVer
      : Math.max(1, Math.trunc(updatedAtMs || 1));
    return {
      botId: String(row.bot_id),
      automationId: String(row.id),
      nextRunAtMs: row.next_run_at != null ? Number(row.next_run_at) : null,
      enabled: Number(row.enabled ?? 0) === 1,
      definitionVersion,
      updatedAtMs,
    };
  });
}

/**
 * Validate a worker receipt's required fields and enforce monotonic `lease_epoch` fencing
 * against `bot_placement_fences`. Rejects stale or fenced epochs with `409 STALE_LEASE_EPOCH`.
 *
 * @param {any} db
 * @param {{ dispatchId: string, botId: string, leaseEpoch: number, outcome: string, result?: any }} payload
 */
export function verifyWorkerReceiptLeaseEpoch(db, payload) {
  const dispatchId = cleanStr(payload?.dispatchId);
  const botId = cleanStr(payload?.botId);
  const outcome = cleanStr(payload?.outcome);
  const leaseEpoch = Number(payload?.leaseEpoch);
  if (!dispatchId || !botId || !outcome || !Number.isInteger(leaseEpoch) || leaseEpoch < 1) {
    throw makeResidentError('invalid_argument', 'dispatchId, botId, outcome, and positive integer leaseEpoch are required', 400);
  }
  const fence = assertBotLeaseActive(db, botId, leaseEpoch);
  const persisted = getBotPlacementFence(db, botId);
  if (persisted && leaseEpoch !== persisted.leaseEpoch) {
    throw makeResidentError(
      STALE_LEASE_EPOCH,
      `Worker receipt for ${dispatchId} carries leaseEpoch ${leaseEpoch}, but authoritative epoch is ${persisted.leaseEpoch}`,
      409,
      { dispatchId, botId, receiptEpoch: leaseEpoch, currentEpoch: persisted.leaseEpoch },
    );
  }
  return { dispatchId, botId, outcome, leaseEpoch, fence };
}

/**
 * Verify `lease_epoch` fencing and idempotently persist a worker receipt keyed by `dispatchId`.
 *
 * @param {any} db
 * @param {{ dispatchId: string, botId: string, leaseEpoch: number, outcome: string, result?: any }} payload
 * @param {number} [now]
 */
export function recordFencedWorkerReceipt(db, payload, now = Date.now()) {
  const checked = verifyWorkerReceiptLeaseEpoch(db, payload);
  return withTransaction(db, () => {
    ensureResidentTables(db);
    const existing = db.prepare('SELECT * FROM bot_worker_fenced_receipts WHERE dispatch_id = ?').get(checked.dispatchId);
    if (existing) {
      return {
        ok: true,
        duplicate: true,
        receipt: {
          dispatchId: String(existing.dispatch_id),
          botId: String(existing.bot_id),
          leaseEpoch: Number(existing.lease_epoch),
          outcome: String(existing.outcome),
          result: JSON.parse(String(existing.result_json ?? '{}')),
          createdAt: Number(existing.created_at),
        },
      };
    }
    const resultObj = payload?.result && typeof payload.result === 'object' ? payload.result : {};
    db.prepare(`
      INSERT INTO bot_worker_fenced_receipts (dispatch_id, bot_id, lease_epoch, outcome, result_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(checked.dispatchId, checked.botId, checked.leaseEpoch, checked.outcome, JSON.stringify(resultObj), now);
    return {
      ok: true,
      duplicate: false,
      receipt: {
        dispatchId: checked.dispatchId,
        botId: checked.botId,
        leaseEpoch: checked.leaseEpoch,
        outcome: checked.outcome,
        result: resultObj,
        createdAt: now,
      },
    };
  });
}

/** @param {any} cmd @param {string} groupId @param {string} deliveryId */
function resolveGroupPayloadDigest(cmd, groupId, deliveryId) {
  const payload = cmd?.payload ?? {};
  const computed = sha256Hex(canonicalJson(payload));
  const declared = cleanStr(cmd?.payloadDigest);
  if (cmd?.payload !== undefined && declared && !sha256EqualHex(computed, declared)) {
    throw makeResidentError('VERIFICATION_FAILED', 'Group delivery payloadDigest mismatch', 422, {
      groupId, deliveryId,
    });
  }
  return { payload, payloadDigest: declared || computed };
}

/** @param {any} cmd */
function parseGroupDeliveryCommand(cmd) {
  const src = cmd && typeof cmd === 'object' ? cmd : {};
  const fields = {
    groupId: cleanStr(src.groupId),
    deliveryId: cleanStr(src.deliveryId),
    senderBotId: cleanStr(src.senderBotId),
    targetBotId: cleanStr(src.targetBotId),
    targetEpoch: Number(src.targetEpoch),
  };
  const allStringsOk = Boolean(fields.groupId && fields.deliveryId && fields.senderBotId && fields.targetBotId);
  if (!allStringsOk || !Number.isInteger(fields.targetEpoch) || fields.targetEpoch < 1) {
    throw makeResidentError('invalid_argument', 'groupId, deliveryId, senderBotId, targetBotId, and positive targetEpoch are required', 400);
  }
  return { ...fields, ...resolveGroupPayloadDigest(src, fields.groupId, fields.deliveryId) };
}

/** @param {any} db @param {string} groupId @param {string} senderBotId @param {string} targetBotId */
function assertGroupMembersExist(db, groupId, senderBotId, targetBotId) {
  if (!tableExists(db, 'bot_groups')) return;
  const row = db.prepare('SELECT record FROM bot_groups WHERE id = ?').get(groupId);
  if (!row) throw makeResidentError('not_found', `Group not found: ${groupId}`, 404, { groupId });
  const rec = JSON.parse(String(row.record ?? '{}'));
  const members = Array.isArray(rec.botIds) ? rec.botIds.map(String) : [];
  if (!members.includes(senderBotId) || !members.includes(targetBotId)) {
    throw makeResidentError('bot_not_in_group', `Sender or target bot is not a member of group ${groupId}`, 403, { groupId, senderBotId, targetBotId });
  }
}

/** @param {any} row */
function mapCrossHostDeliveryRow(row) {
  return {
    groupId: String(row.group_id),
    deliveryId: String(row.delivery_id),
    seq: Number(row.seq),
    senderBotId: String(row.sender_bot_id),
    targetBotId: String(row.target_bot_id),
    targetEpoch: Number(row.target_epoch),
    payloadDigest: String(row.payload_digest),
    payload: JSON.parse(String(row.payload_json ?? '{}')),
    status: String(row.status || 'delivered'),
    createdAt: Number(row.created_at),
  };
}

/**
 * Single-writer cross-host group delivery:
 * - Strictly preserves per-group monotonic `seq` inside `BEGIN IMMEDIATE`
 * - Deduplicates by `(group_id, delivery_id)` (rejecting digest mismatch)
 * - Verifies `targetBotId` holds active authoritative `targetEpoch` (`STALE_LEASE_EPOCH` on drift)
 *
 * @param {any} db
 * @param {{ groupId: string, deliveryId: string, senderBotId: string, targetBotId: string, targetEpoch: number, payload?: any, payloadDigest?: string }} cmd
 * @param {number} [now]
 */
export function submitCrossHostGroupDelivery(db, cmd, now = Date.now()) {
  const parsed = parseGroupDeliveryCommand(cmd);
  return withTransaction(db, () => {
    ensureResidentTables(db);
    assertGroupMembersExist(db, parsed.groupId, parsed.senderBotId, parsed.targetBotId);

    const existing = db.prepare(
      'SELECT * FROM bot_cross_host_group_deliveries WHERE group_id = ? AND delivery_id = ?',
    ).get(parsed.groupId, parsed.deliveryId);
    if (existing) {
      if (!sha256EqualHex(String(existing.payload_digest), parsed.payloadDigest)) {
        throw makeResidentError('IDEMPOTENCY_DIGEST_MISMATCH', `Delivery ${parsed.deliveryId} already exists with a different payloadDigest`, 409, {
          groupId: parsed.groupId,
          deliveryId: parsed.deliveryId,
        });
      }
      return { ok: true, duplicate: true, code: GROUP_DELIVERY_DUPLICATE, delivery: mapCrossHostDeliveryRow(existing) };
    }

    assertBotLeaseActive(db, parsed.targetBotId, parsed.targetEpoch);
    const persisted = getBotPlacementFence(db, parsed.targetBotId);
    if (persisted && parsed.targetEpoch !== persisted.leaseEpoch) {
      throw makeResidentError(
        STALE_LEASE_EPOCH,
        `Target bot ${parsed.targetBotId} epoch mismatch: got ${parsed.targetEpoch}, active ${persisted.leaseEpoch}`,
        409,
        { groupId: parsed.groupId, targetBotId: parsed.targetBotId, targetEpoch: parsed.targetEpoch, currentEpoch: persisted.leaseEpoch },
      );
    }

    const nextSeq = Number(
      db.prepare('SELECT coalesce(max(seq), 0) AS max_seq FROM bot_cross_host_group_deliveries WHERE group_id = ?').get(parsed.groupId)?.max_seq ?? 0,
    ) + 1;
    db.prepare(`
      INSERT INTO bot_cross_host_group_deliveries (
        group_id, delivery_id, seq, sender_bot_id, target_bot_id, target_epoch, payload_digest, payload_json, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'delivered', ?)
    `).run(
      parsed.groupId, parsed.deliveryId, nextSeq, parsed.senderBotId, parsed.targetBotId,
      parsed.targetEpoch, parsed.payloadDigest, JSON.stringify(parsed.payload), now,
    );
    const inserted = db.prepare(
      'SELECT * FROM bot_cross_host_group_deliveries WHERE group_id = ? AND delivery_id = ?',
    ).get(parsed.groupId, parsed.deliveryId);
    return { ok: true, duplicate: false, delivery: mapCrossHostDeliveryRow(inserted) };
  });
}

/** @param {any} db @param {string} groupId */
export function listCrossHostGroupDeliveries(db, groupId) {
  const cleanGroup = cleanStr(groupId);
  if (!cleanGroup || !db || !tableExists(db, 'bot_cross_host_group_deliveries')) return [];
  return db.prepare(
    'SELECT * FROM bot_cross_host_group_deliveries WHERE group_id = ? ORDER BY seq ASC',
  ).all(cleanGroup).map(mapCrossHostDeliveryRow);
}

/** @param {any} grant @param {string} actionDigest @param {number} leaseEpoch @param {any} opts @param {number} now */
function assertStandingGrantValid(grant, actionDigest, leaseEpoch, opts, now) {
  if (grant.revoked === true || grant.revokedAtMs != null) {
    throw makeResidentError(STANDING_GRANT_REVOKED, 'Standing grant has been revoked', 403, { grantId: grant.grantId ?? grant.id ?? null });
  }
  if (Number.isFinite(grant.expiresAtMs) && now >= Number(grant.expiresAtMs)) {
    throw makeResidentError(APPROVAL_EXPIRED, 'Standing grant has expired', 409, { grantId: grant.grantId ?? grant.id ?? null });
  }
  if (grant.leaseEpoch != null && Number(grant.leaseEpoch) !== leaseEpoch) {
    throw makeResidentError(STALE_LEASE_EPOCH, 'Standing grant leaseEpoch does not match active execution epoch', 409, {
      grantEpoch: grant.leaseEpoch, leaseEpoch,
    });
  }
  if (grant.actionDigest && actionDigest && grant.actionDigest !== actionDigest) {
    throw makeResidentError(APPROVAL_ACTION_DIGEST_MISMATCH, 'Action digest does not match standing grant', 409);
  }
  if (Array.isArray(grant.allowedTools) && opts.toolName && !grant.allowedTools.includes(opts.toolName)) {
    throw makeResidentError(STANDING_GRANT_REVOKED, `Tool ${opts.toolName} is outside standing grant allowlist`, 403);
  }
  if (Array.isArray(grant.allowedTargets) && opts.target && !grant.allowedTargets.includes(opts.target)) {
    throw makeResidentError(STANDING_GRANT_REVOKED, `Target ${opts.target} is outside standing grant allowlist`, 403);
  }
}

/** @param {any} approval @param {string} actionDigest @param {number} leaseEpoch @param {number} now */
function assertApprovalRecordValid(approval, actionDigest, leaseEpoch, now) {
  if (!approval) return;
  if (approval.consumedAtMs != null) {
    throw makeResidentError(APPROVAL_ALREADY_CONSUMED, 'Approval request was already consumed', 409);
  }
  if (Number.isFinite(approval.expiresAtMs) && now >= Number(approval.expiresAtMs)) {
    throw makeResidentError(APPROVAL_EXPIRED, 'Approval request has expired', 409);
  }
  if (approval.actionDigest && approval.actionDigest !== actionDigest) {
    throw makeResidentError(APPROVAL_ACTION_DIGEST_MISMATCH, 'Approval actionDigest mismatch', 409);
  }
  if (approval.leaseEpoch != null && Number(approval.leaseEpoch) !== leaseEpoch) {
    throw makeResidentError(STALE_LEASE_EPOCH, 'Approval leaseEpoch is stale', 409, {
      approvalEpoch: approval.leaseEpoch, leaseEpoch,
    });
  }
}

/** @param {any} db @param {string} botId @param {number} leaseEpoch */
function assertExactBotEpoch(db, botId, leaseEpoch) {
  if (!db || !botId) return;
  assertBotLeaseActive(db, botId, leaseEpoch);
  const persisted = getBotPlacementFence(db, botId);
  if (persisted && leaseEpoch !== persisted.leaseEpoch) {
    throw makeResidentError(STALE_LEASE_EPOCH, `Stale execution authorization epoch ${leaseEpoch} (active ${persisted.leaseEpoch})`, 409, {
      botId, leaseEpoch, currentEpoch: persisted.leaseEpoch,
    });
  }
}

/** @param {any} db @param {string} requestId @param {string} botId @param {string} actionDigest @param {number} leaseEpoch @param {number} now */
function recordConsumedApprovalInTx(db, requestId, botId, actionDigest, leaseEpoch, now) {
  if (!db) return;
  withTransaction(db, () => {
    ensureResidentTables(db);
    const existing = db.prepare('SELECT request_id FROM bot_consumed_approvals WHERE request_id = ?').get(requestId);
    if (existing) {
      throw makeResidentError(APPROVAL_ALREADY_CONSUMED, `Approval ${requestId} has already been consumed`, 409, { requestId });
    }
    db.prepare(
      'INSERT INTO bot_consumed_approvals (request_id, bot_id, action_digest, lease_epoch, consumed_at) VALUES (?, ?, ?, ?, ?)',
    ).run(requestId, botId || null, actionDigest, leaseEpoch, now);
  });
}

/**
 * Verify execution authorization at the real tool execution boundary:
 * - Enforces active `leaseEpoch` against `bot_placement_fences` (when `db` + `botId` supplied)
 * - Validates `standingGrant` (revocation, expiry, epoch, allowlist) OR one-time `requestId` approval
 *   (single atomic consumption via `bot_consumed_approvals` when `db` is supplied).
 *
 * @param {{
 *   db?: any,
 *   botId?: string | null,
 *   requestId?: string | null,
 *   approval?: { actionDigest?: string, leaseEpoch?: number, expiresAtMs?: number | null, consumedAtMs?: number | null } | null,
 *   actionDigest: string,
 *   leaseEpoch: number,
 *   standingGrant?: { id?: string, grantId?: string, revoked?: boolean, revokedAtMs?: number | null, expiresAtMs?: number | null, leaseEpoch?: number | null, actionDigest?: string, allowedTools?: string[], allowedTargets?: string[] } | null,
 *   toolName?: string,
 *   target?: string,
 *   now?: number,
 * }} params
 */
export function verifyExecutionAuthorization(params) {
  const now = Number.isFinite(params?.now) ? Number(params.now) : Date.now();
  const actionDigest = cleanStr(params?.actionDigest);
  const leaseEpoch = Number(params?.leaseEpoch);
  const requestId = cleanStr(params?.requestId);
  const botId = cleanStr(params?.botId);
  if (!actionDigest || !Number.isInteger(leaseEpoch) || leaseEpoch < 1) {
    throw makeResidentError('invalid_argument', 'actionDigest and positive integer leaseEpoch are required', 400);
  }
  assertExactBotEpoch(params?.db, botId, leaseEpoch);
  if (params?.standingGrant) {
    assertStandingGrantValid(params.standingGrant, actionDigest, leaseEpoch, params, now);
    return {
      ok: true, authorized: true, kind: 'standing_grant',
      grantId: params.standingGrant.grantId ?? params.standingGrant.id ?? null,
      requestId: requestId || null, actionDigest, leaseEpoch, verifiedAtMs: now,
    };
  }
  if (!requestId) {
    throw makeResidentError('invalid_argument', 'Either requestId or standingGrant is required', 400);
  }
  assertApprovalRecordValid(params?.approval, actionDigest, leaseEpoch, now);
  recordConsumedApprovalInTx(params?.db, requestId, botId, actionDigest, leaseEpoch, now);
  return { ok: true, authorized: true, kind: 'approval', requestId, actionDigest, leaseEpoch, consumedAtMs: now };
}

/**
 * Live connection-level revocation registry for local tunnel & remote MCP connections.
 * Revoking a `grantId` (or `botId`) immediately invalidates and tears down all already-established
 * connection handles so subsequent write calls throw `STANDING_GRANT_REVOKED`.
 */
export class ConnectionRevocationRegistry {
  constructor() {
    /** @type {Set<string>} */
    this.revokedGrants = new Set();
    /** @type {Map<string, { connectionId: string, grantId: string, botId: string | null, kind: string, active: boolean, revokedReason: string | null, close: (() => void) | null }>} */
    this.connections = new Map();
  }

  /** @param {string} grantId */
  isGrantRevoked(grantId) {
    return this.revokedGrants.has(cleanStr(grantId));
  }

  /**
   * Register an established connection handle bound to `grantId`.
   * @param {{ connectionId?: string, grantId: string, botId?: string | null, kind?: string, close?: (() => void) | null }} spec
   */
  registerConnection(spec) {
    const grantId = cleanStr(spec?.grantId);
    if (!grantId) throw makeResidentError('invalid_argument', 'grantId is required to register a connection', 400);
    if (this.revokedGrants.has(grantId)) {
      throw makeResidentError(STANDING_GRANT_REVOKED, `Grant ${grantId} is already revoked`, 403, { grantId });
    }
    const connectionId = cleanStr(spec?.connectionId) || `conn-${crypto.randomUUID().slice(0, 12)}`;
    const entry = {
      connectionId,
      grantId,
      botId: cleanStr(spec?.botId) || null,
      kind: cleanStr(spec?.kind) || 'mcp',
      active: true,
      revokedReason: null,
      close: typeof spec?.close === 'function' ? spec.close : null,
    };
    this.connections.set(connectionId, entry);
    return {
      connectionId,
      grantId,
      botId: entry.botId,
      kind: entry.kind,
      isActive: () => entry.active && !this.revokedGrants.has(grantId),
      assertWritable: () => this.assertConnectionWritable(connectionId),
      /** @template T @param {() => T} fn @returns {T} */
      invokeWrite: (fn) => {
        this.assertConnectionWritable(connectionId);
        return fn();
      },
      close: () => {
        entry.active = false;
        this.connections.delete(connectionId);
        try { entry.close?.(); } catch { /* Best-effort connection close. */ }
      },
    };
  }

  /** @param {string} connectionId */
  assertConnectionWritable(connectionId) {
    const entry = this.connections.get(cleanStr(connectionId));
    if (!entry || !entry.active || this.revokedGrants.has(entry.grantId)) {
      throw makeResidentError(
        STANDING_GRANT_REVOKED,
        `Connection ${connectionId} has been invalidated by grant revocation`,
        403,
        { connectionId, grantId: entry?.grantId ?? null, reason: entry?.revokedReason ?? 'grant_revoked' },
      );
    }
    return true;
  }

  /** @param {string} grantId @param {{ reason?: string }} [options] */
  revokeGrant(grantId, options = {}) {
    const cleanGrant = cleanStr(grantId);
    if (!cleanGrant) return { revoked: false, grantId: '', invalidatedConnectionIds: [] };
    this.revokedGrants.add(cleanGrant);
    /** @type {string[]} */
    const invalidated = [];
    for (const entry of this.connections.values()) {
      if (entry.grantId !== cleanGrant || !entry.active) continue;
      entry.active = false;
      entry.revokedReason = cleanStr(options.reason) || 'grant_revoked';
      invalidated.push(entry.connectionId);
      try { entry.close?.(); } catch { /* Best-effort teardown on revocation. */ }
    }
    return { revoked: true, grantId: cleanGrant, invalidatedConnectionIds: invalidated };
  }

  /** @param {string} botId @param {{ reason?: string }} [options] */
  revokeBot(botId, options = {}) {
    const cleanBot = cleanStr(botId);
    /** @type {string[]} */
    const invalidated = [];
    for (const entry of this.connections.values()) {
      if (entry.botId !== cleanBot || !entry.active) continue;
      this.revokedGrants.add(entry.grantId);
      entry.active = false;
      entry.revokedReason = cleanStr(options.reason) || 'bot_revoked';
      invalidated.push(entry.connectionId);
      try { entry.close?.(); } catch { /* Best-effort teardown on bot revocation. */ }
    }
    return { revoked: true, botId: cleanBot, invalidatedConnectionIds: invalidated };
  }
}
