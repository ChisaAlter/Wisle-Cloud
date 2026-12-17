/**
 * Governance SQLite store accessors (`automation_claims`, `webhook_events`,
 * `tool_wal`, `bot_budgets`, `bot_usage_daily`, `crew_adoptions`) and shared query helpers.
 */
import crypto from 'node:crypto';
import { BOT_WEBHOOK_MAX_SKEW_SEC } from '../../src/shared/index.js';
import { assertDatabaseWritable, withTransaction } from './db.js';
import { BotWorkError, trimStr } from './work-store-helpers.js';
export { createBudgetAccess } from './work-store-budget.js';

export const CLAIM_TRIGGER_KINDS = Object.freeze(['schedule', 'manual', 'webhook', 'folder']);
export const CLAIM_STATUSES = Object.freeze([
  'claimed', 'running', 'completed', 'failed', 'interrupted', 'skipped_budget',
]);
export const WEBHOOK_EVENT_STATUSES = Object.freeze(['accepted', 'dispatched', 'failed', 'rejected']);
export const TOOL_WAL_STATUSES = Object.freeze(['intent', 'committed', 'failed', 'unknown']);
export const CREW_ADOPTION_STATUSES = Object.freeze(['active', 'released']);
export const MAX_CLAIM_TRIGGER_CONTEXT_BYTES = 64 * 1024;
export const MIN_WEBHOOK_EVENT_RETENTION_MS = BOT_WEBHOOK_MAX_SKEW_SEC * 2 * 1000;
const MIN_CLAIM_PRUNE_RETENTION_MS = 15 * 60_000;
const MIN_TOOL_WAL_PRUNE_RETENTION_MS = 86_400_000;

const TERMINAL_CLAIM_STATUSES = new Set(['completed', 'failed', 'interrupted', 'skipped_budget']);

/** @param {unknown} ctx */
export function serializeClaimTriggerContext(ctx) {
  if (ctx === null || ctx === undefined) return null;
  let serialized;
  try {
    serialized = JSON.stringify(ctx);
  } catch {
    return null;
  }
  if (typeof serialized !== 'string') return null;
  if (Buffer.byteLength(serialized, 'utf8') <= MAX_CLAIM_TRIGGER_CONTEXT_BYTES) {
    return serialized;
  }
  const obj = typeof ctx === 'object' ? /** @type {Record<string, any>} */ (ctx) : {};
  const rawPayload = typeof obj.payload === 'string'
    ? obj.payload
    : (() => {
      try { return JSON.stringify(obj.payload ?? ctx); } catch { return String(obj.payload ?? ''); }
    })();
  const previewBudget = Math.max(256, MAX_CLAIM_TRIGGER_CONTEXT_BYTES - 2048);
  const preview = Buffer.from(String(rawPayload), 'utf8').subarray(0, previewBudget).toString('utf8');
  return JSON.stringify({
    ...(obj.webhookId !== undefined ? { webhookId: obj.webhookId } : {}),
    ...(obj.eventId !== undefined ? { eventId: obj.eventId } : {}),
    ...(obj.watchPath !== undefined ? { watchPath: obj.watchPath } : {}),
    ...(Array.isArray(obj.changedPaths) ? { changedPaths: obj.changedPaths.slice(0, 20) } : {}),
    payload: preview,
    payloadTruncated: true,
  });
}

/** @param {unknown} raw */
export function parseClaimTriggerContext(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/** @param {unknown} value @param {number} [fallback] */
export const numOr = (value, fallback = 0) => (typeof value === 'number' && Number.isFinite(value) ? value : fallback);

/** @param {unknown} value */
export const nullableNum = (value) => {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
};

/** @param {unknown} value @param {number} def @param {number} [max] */
export const clampLimit = (value, def, max = 500) => Math.min(Math.max(1, Number(value) || def), max);

/**
 * Build a parameterized WHERE clause from `[sqlExpr, paramOrUndefined]` pairs.
 * @param {Array<[string, any]>} filters
 */
export function buildWhere(filters) {
  const clauses = [];
  const params = [];
  for (const [clause, val] of filters) {
    if (val === null || val === undefined || val === false) continue;
    clauses.push(clause);
    if (val !== true) params.push(val);
  }
  return { whereSql: clauses.length ? `WHERE ${clauses.join(' AND ')}` : '', params };
}

/** @param {any} row */
const mapClaimRow = (row) => (row ? {
  claimId: row.claim_id, automationId: row.automation_id, botId: row.bot_id,
  slotAt: row.slot_at, triggerKind: row.trigger_kind, status: row.status,
  coalescedCount: row.coalesced_count, runId: row.run_id ?? null,
  sessionId: row.session_id ?? null, error: row.error ?? null,
  triggerContext: parseClaimTriggerContext(row.trigger_context),
  bootEpoch: row.boot_epoch ?? null,
  claimedAt: row.claimed_at, finishedAt: row.finished_at ?? null,
} : null);

/** @param {any} row */
const mapWebhookEventRow = (row) => (row ? {
  id: row.id, botId: row.bot_id, webhookId: row.webhook_id, eventId: row.event_id,
  signatureTs: row.signature_ts, status: row.status, automationId: row.automation_id ?? null,
  payloadSha256: row.payload_sha256, receivedAt: row.received_at,
} : null);

/** @param {any} row */
const mapToolWalRow = (row) => (row ? {
  walId: row.wal_id, botId: row.bot_id, sessionId: row.session_id,
  toolName: row.tool_name, action: row.action, idempotencyKey: row.idempotency_key ?? null,
  effect: row.effect, argsDigest: row.args_digest, status: row.status,
  resultSummary: row.result_summary ?? null, createdAt: row.created_at, updatedAt: row.updated_at,
} : null);

/** @param {any} row */
const mapCrewAdoptionRow = (row) => (row ? {
  sessionId: row.session_id, botId: row.bot_id, workspaceId: row.workspace_id ?? null,
  cwd: row.cwd ?? null, title: row.title ?? null, role: row.role,
  status: row.status, membershipEpoch: Number(row.membership_epoch ?? 1),
  adoptedAt: row.adopted_at, releasedAt: row.released_at ?? null,
} : null);

/** @param {any} input @param {number} now */
function parseClaimSlotInput(input, now) {
  const src = input && typeof input === 'object' ? input : {};
  const automationId = trimStr(src.automationId);
  const botId = trimStr(src.botId);
  const autoSlot = src.autoSlot === true;
  const rawSlot = src.slotAt === undefined && autoSlot ? now : Number(src.slotAt);
  const triggerKind = trimStr(src.triggerKind || 'schedule');
  if (!automationId || !botId || !Number.isFinite(rawSlot) || !CLAIM_TRIGGER_KINDS.includes(triggerKind)) {
    throw new BotWorkError('invalid_argument', 'automationId, botId, finite slotAt, and valid triggerKind are required');
  }
  return {
    automationId,
    botId,
    autoSlot,
    slotAt: Math.trunc(rawSlot),
    triggerKind,
    claimId: trimStr(src.claimId) || crypto.randomUUID(),
    coalesced: Math.max(1, Math.floor(numOr(src.coalescedCount, 1))),
    runId: trimStr(src.runId) || null,
    sessionId: trimStr(src.sessionId) || null,
    triggerContextJson: serializeClaimTriggerContext(src.triggerContext),
    bootEpoch: trimStr(src.bootEpoch) || null,
  };
}

/** @param {import('node:sqlite').DatabaseSync} db */
export function createClaimsAccess(db) {
  const byId = db.prepare('SELECT * FROM automation_claims WHERE claim_id = ?');
  const bySlot = db.prepare('SELECT * FROM automation_claims WHERE automation_id = ? AND slot_at = ?');
  const maxSlotStmt = db.prepare('SELECT coalesce(max(slot_at), 0) AS max_slot FROM automation_claims WHERE automation_id = ?');

  function claimAutomationSlot(/** @type {any} */ input, now = Date.now()) {
    const p = parseClaimSlotInput(input, now);
    return withTransaction(db, () => {
      let effectiveSlot = p.slotAt;
      if (p.autoSlot) {
        const maxSlot = Number(maxSlotStmt.get(p.automationId)?.max_slot ?? 0);
        if (effectiveSlot <= maxSlot) effectiveSlot = maxSlot + 1;
      } else {
        const existing = bySlot.get(p.automationId, effectiveSlot);
        if (existing) return { claimed: false, claim: mapClaimRow(existing) };
      }
      db.prepare(
        `INSERT INTO automation_claims (claim_id, automation_id, bot_id, slot_at, trigger_kind, status, coalesced_count, run_id, session_id, error, trigger_context, boot_epoch, claimed_at, finished_at)
         VALUES (?, ?, ?, ?, ?, 'claimed', ?, ?, ?, NULL, ?, ?, ?, NULL)`,
      ).run(p.claimId, p.automationId, p.botId, effectiveSlot, p.triggerKind, p.coalesced,
        p.runId, p.sessionId, p.triggerContextJson, p.bootEpoch, now);
      return { claimed: true, claim: mapClaimRow(byId.get(p.claimId)) };
    });
  }

  function updateAutomationClaim(/** @type {any} */ claimId, patch = /** @type {any} */ ({}), now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const cur = mapClaimRow(byId.get(String(claimId)));
    if (!cur) return null;
    const status = patch.status !== undefined ? trimStr(patch.status) : cur.status;
    if (!CLAIM_STATUSES.includes(status)) throw new BotWorkError('invalid_argument', `Invalid claim status: ${String(patch.status)}`);
    const finishedAt = patch.finishedAt !== undefined
      ? patch.finishedAt
      : (TERMINAL_CLAIM_STATUSES.has(status) ? (cur.finishedAt ?? now) : cur.finishedAt);
    db.prepare(
      'UPDATE automation_claims SET status = ?, coalesced_count = ?, run_id = ?, session_id = ?, error = ?, finished_at = ? WHERE claim_id = ?',
    ).run(
      status, Math.max(1, Math.floor(numOr(patch.coalescedCount, cur.coalescedCount))),
      patch.runId !== undefined ? (trimStr(patch.runId) || null) : cur.runId,
      patch.sessionId !== undefined ? (trimStr(patch.sessionId) || null) : cur.sessionId,
      patch.error !== undefined ? (patch.error === null ? null : String(patch.error)) : cur.error,
      finishedAt, cur.claimId,
    );
    return mapClaimRow(byId.get(cur.claimId));
  }

  function listAutomationClaims({ automationId = null, botId = null, status = null, limit = 100 } = {}) {
    const { whereSql, params } = buildWhere([
      ['automation_id = ?', automationId ? String(automationId) : null],
      ['bot_id = ?', botId ? String(botId) : null],
      ['status = ?', status ? String(status) : null],
    ]);
    return db.prepare(`SELECT * FROM automation_claims ${whereSql} ORDER BY claimed_at DESC LIMIT ?`)
      .all(...params, clampLimit(limit, 100)).map(mapClaimRow);
  }

  function markInterruptedAutomationClaims(now = Date.now(), options = /** @type {any} */ ({})) {
    const excludeBootEpoch = trimStr(options?.excludeBootEpoch);
    const excludeClaimIds = Array.isArray(options?.excludeClaimIds)
      ? options.excludeClaimIds.map(String).filter(Boolean)
      : [];
    const { whereSql, params } = buildWhere([
      ["status IN ('claimed','running')", true],
      ['(boot_epoch IS NULL OR boot_epoch != ?)', excludeBootEpoch || null],
      ['claim_id NOT IN (SELECT value FROM json_each(?))', excludeClaimIds.length > 0 ? JSON.stringify(excludeClaimIds) : null],
    ]);
    return withTransaction(db, () => {
      const claimIds = db.prepare(`SELECT claim_id FROM automation_claims ${whereSql}`)
        .all(...params).map((r) => String(r.claim_id));
      if (claimIds.length > 0) {
        db.prepare(
          `UPDATE automation_claims SET status = 'interrupted', error = coalesce(error, 'process_restarted'), finished_at = coalesce(finished_at, ?) ${whereSql}`,
        ).run(now, ...params);
      }
      return { count: claimIds.length, claimIds };
    });
  }

  function pruneAutomationClaims(olderThanMs = 7 * 86_400_000, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const retentionMs = Math.max(MIN_CLAIM_PRUNE_RETENTION_MS, numOr(olderThanMs, 7 * 86_400_000));
    const cutoff = now - retentionMs;
    return Number(
      db.prepare(
        "DELETE FROM automation_claims WHERE status IN ('completed','failed','interrupted','skipped_budget') AND coalesce(finished_at, claimed_at) < ?",
      ).run(cutoff).changes ?? 0,
    );
  }

  return {
    claimAutomationSlot,
    getAutomationClaim: (/** @type {any} */ claimId) => mapClaimRow(byId.get(String(claimId))),
    updateAutomationClaim, listAutomationClaims, markInterruptedAutomationClaims, pruneAutomationClaims,
  };
}

/** @param {import('node:sqlite').DatabaseSync} db */
export function createWebhookEventsAccess(db) {
  const byId = db.prepare('SELECT * FROM webhook_events WHERE id = ?');
  const byPair = db.prepare('SELECT * FROM webhook_events WHERE webhook_id = ? AND event_id = ?');
  const claimById = db.prepare('SELECT * FROM automation_claims WHERE claim_id = ?');
  const claimBySlot = db.prepare('SELECT * FROM automation_claims WHERE automation_id = ? AND slot_at = ?');
  const maxClaimSlotStmt = db.prepare('SELECT coalesce(max(slot_at), 0) AS max_slot FROM automation_claims WHERE automation_id = ?');
  const insertWebhookStmt = db.prepare(
    'INSERT INTO webhook_events (id, bot_id, webhook_id, event_id, signature_ts, status, automation_id, payload_sha256, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  );
  const insertClaimStmt = db.prepare(
    `INSERT INTO automation_claims (claim_id, automation_id, bot_id, slot_at, trigger_kind, status, coalesced_count, run_id, session_id, error, trigger_context, boot_epoch, claimed_at, finished_at)
     VALUES (?, ?, ?, ?, 'webhook', 'claimed', ?, ?, NULL, NULL, ?, ?, ?, NULL)`,
  );

  /** @param {any} input */
  function parseWebhookRecordInput(input) {
    const botId = trimStr(input?.botId);
    const webhookId = trimStr(input?.webhookId);
    const eventId = trimStr(input?.eventId);
    const payloadSha256 = trimStr(input?.payloadSha256);
    const status = trimStr(input?.status || 'accepted');
    const signatureTs = Number(input?.signatureTs);
    if (!botId || !webhookId || !eventId || !payloadSha256 || !Number.isFinite(signatureTs) || !WEBHOOK_EVENT_STATUSES.includes(status)) {
      throw new BotWorkError('invalid_argument', 'Invalid webhook_events record input');
    }
    return {
      id: trimStr(input?.id) || crypto.randomUUID(),
      botId,
      webhookId,
      eventId,
      payloadSha256,
      status,
      signatureTs: Math.trunc(signatureTs),
      automationId: trimStr(input?.automationId) || null,
    };
  }

  /** @param {any} existing @param {string} payloadSha256 */
  function buildExistingWebhookOutcome(existing, payloadSha256) {
    const existingEvent = mapWebhookEventRow(existing);
    if (existingEvent && existingEvent.payloadSha256 !== payloadSha256) {
      return {
        ok: false, status: 409, duplicate: false, conflict: true, code: 'payload_conflict',
        expectedPayloadSha256: existingEvent.payloadSha256, receivedPayloadSha256: payloadSha256,
        event: existingEvent, claims: [],
      };
    }
    return { ok: true, status: 200, duplicate: true, conflict: false, event: existingEvent, claims: [] };
  }

  /** @param {any} spec */
  function parseWebhookClaimSpec(spec) {
    const automationId = trimStr(spec?.automationId);
    const claimBotId = trimStr(spec?.botId);
    const requestedSlot = Number(spec?.slotAt);
    if (!automationId || !claimBotId || !Number.isFinite(requestedSlot)) {
      throw new BotWorkError('invalid_argument', 'Webhook claim requires automationId, botId, and finite slotAt');
    }
    return {
      automationId, claimBotId, requestedSlot: Math.trunc(requestedSlot),
      autoSlot: spec?.autoSlot === true, claimId: trimStr(spec?.claimId) || crypto.randomUUID(),
      runId: trimStr(spec?.runId) || null, coalesced: Math.max(1, Math.floor(numOr(spec?.coalescedCount, 1))),
      triggerContextJson: serializeClaimTriggerContext(spec?.triggerContext), bootEpoch: trimStr(spec?.bootEpoch) || null,
    };
  }

  /** @param {any} spec @param {number} now */
  function claimWebhookTargetInTx(spec, now) {
    const p = parseWebhookClaimSpec(spec);
    let effectiveSlot = p.requestedSlot;
    if (p.autoSlot) {
      const maxSlot = Number(maxClaimSlotStmt.get(p.automationId)?.max_slot ?? 0);
      if (effectiveSlot <= maxSlot) effectiveSlot = maxSlot + 1;
    } else {
      const existingClaim = claimBySlot.get(p.automationId, effectiveSlot);
      if (existingClaim) {
        return { automationId: p.automationId, botId: p.claimBotId, runId: p.runId, claimed: false, claim: mapClaimRow(existingClaim) };
      }
    }
    insertClaimStmt.run(p.claimId, p.automationId, p.claimBotId, effectiveSlot, p.coalesced, p.runId, p.triggerContextJson, p.bootEpoch, now);
    return { automationId: p.automationId, botId: p.claimBotId, runId: p.runId, claimed: true, claim: mapClaimRow(claimById.get(p.claimId)) };
  }

  function recordWebhookEvent(/** @type {any} */ input, now = Date.now()) {
    const rec = parseWebhookRecordInput(input);
    return withTransaction(db, () => {
      const existing = byPair.get(rec.webhookId, rec.eventId);
      if (existing) {
        const outcome = buildExistingWebhookOutcome(existing, rec.payloadSha256);
        return outcome.conflict
          ? {
            duplicate: false,
            conflict: true,
            code: outcome.code,
            expectedPayloadSha256: outcome.expectedPayloadSha256,
            receivedPayloadSha256: outcome.receivedPayloadSha256,
            event: outcome.event,
          }
          : { duplicate: true, conflict: false, event: outcome.event };
      }
      insertWebhookStmt.run(
        rec.id, rec.botId, rec.webhookId, rec.eventId, rec.signatureTs, rec.status, rec.automationId, rec.payloadSha256, now,
      );
      return { duplicate: false, conflict: false, event: mapWebhookEventRow(byId.get(rec.id)) };
    });
  }

  /**
   * Atomically deduplicate `(webhook_id, event_id)` (detecting `payload_sha256`
   * conflicts with HTTP 409 semantics), persist `webhook_events`, and insert all
   * matching `automation_claims` rows inside ONE SQLite `BEGIN IMMEDIATE` transaction.
   * @param {any} input
   * @param {number} [now]
   */
  function ingestWebhookEventAtomic(input, now = Date.now()) {
    const rec = parseWebhookRecordInput(input);
    const claimSpecs = Array.isArray(input?.claims) ? input.claims : [];
    return withTransaction(db, () => {
      const existing = byPair.get(rec.webhookId, rec.eventId);
      if (existing) return buildExistingWebhookOutcome(existing, rec.payloadSha256);
      insertWebhookStmt.run(
        rec.id, rec.botId, rec.webhookId, rec.eventId, rec.signatureTs, rec.status, rec.automationId, rec.payloadSha256, now,
      );
      const claims = claimSpecs.map((/** @type {any} */ spec) => claimWebhookTargetInTx(spec, now));
      return {
        ok: true,
        status: 200,
        duplicate: false,
        conflict: false,
        event: mapWebhookEventRow(byId.get(rec.id)),
        claims,
      };
    });
  }

  function updateWebhookEventStatus(/** @type {any} */ id, /** @type {any} */ status, /** @type {{ automationId?: any }} */ { automationId } = {}) {
    assertDatabaseWritable(db, 'db_read_only');
    const cleanStatus = trimStr(status);
    if (!WEBHOOK_EVENT_STATUSES.includes(cleanStatus)) {
      throw new BotWorkError('invalid_argument', `Invalid webhook event status: ${String(status)}`);
    }
    const info = automationId !== undefined
      ? db.prepare('UPDATE webhook_events SET status = ?, automation_id = ? WHERE id = ?').run(cleanStatus, trimStr(automationId) || null, String(id))
      : db.prepare('UPDATE webhook_events SET status = ? WHERE id = ?').run(cleanStatus, String(id));
    return Number(info.changes ?? 0) === 0 ? null : mapWebhookEventRow(byId.get(String(id)));
  }

  function listWebhookEvents({ botId = null, webhookId = null, limit = 100 } = {}) {
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['webhook_id = ?', webhookId ? String(webhookId) : null],
    ]);
    return db.prepare(`SELECT * FROM webhook_events ${whereSql} ORDER BY received_at DESC LIMIT ?`)
      .all(...params, clampLimit(limit, 100)).map(mapWebhookEventRow);
  }

  function pruneWebhookEvents(olderThanMs = 86_400_000, now = Date.now(), options = /** @type {any} */ ({})) {
    assertDatabaseWritable(db, 'db_read_only');
    const customSkew = typeof options?.maxSkewSec === 'number' && Number.isFinite(options.maxSkewSec) && options.maxSkewSec > 0
      ? options.maxSkewSec
      : BOT_WEBHOOK_MAX_SKEW_SEC;
    const minRetentionMs = Math.max(MIN_WEBHOOK_EVENT_RETENTION_MS, customSkew * 2 * 1000);
    const effectiveRetention = Math.max(minRetentionMs, numOr(olderThanMs, 86_400_000));
    const cutoff = now - effectiveRetention;
    return Number(db.prepare('DELETE FROM webhook_events WHERE received_at < ?').run(cutoff).changes ?? 0);
  }

  return {
    recordWebhookEvent,
    ingestWebhookEventAtomic,
    getWebhookEvent: (/** @type {any} */ id) => mapWebhookEventRow(byId.get(String(id))),
    updateWebhookEventStatus,
    listWebhookEvents,
    pruneWebhookEvents,
  };
}

/** @param {import('node:sqlite').DatabaseSync} db */
export function createToolWalAccess(db) {
  const byId = db.prepare('SELECT * FROM tool_wal WHERE wal_id = ?');
  const byIdem = db.prepare('SELECT * FROM tool_wal WHERE bot_id = ? AND idempotency_key = ?');

  function appendToolWalIntent(/** @type {any} */ input, now = Date.now()) {
    const botId = trimStr(input?.botId);
    const sessionId = trimStr(input?.sessionId);
    const toolName = trimStr(input?.toolName);
    const action = trimStr(input?.action);
    const effect = trimStr(input?.effect);
    const argsDigest = trimStr(input?.argsDigest);
    if (!botId || !sessionId || !toolName || !action || !effect || !argsDigest) {
      throw new BotWorkError('invalid_argument', 'botId, sessionId, toolName, action, effect, and argsDigest are required');
    }
    const walId = trimStr(input?.walId) || crypto.randomUUID();
    const idempotencyKey = trimStr(input?.idempotencyKey) || null;
    return withTransaction(db, () => {
      if (idempotencyKey) {
        const existing = byIdem.get(botId, idempotencyKey);
        if (existing) return { deduplicated: true, entry: mapToolWalRow(existing) };
      }
      db.prepare(
        `INSERT INTO tool_wal (wal_id, bot_id, session_id, tool_name, action, idempotency_key, effect, args_digest, status, result_summary, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'intent', NULL, ?, ?)`,
      ).run(walId, botId, sessionId, toolName, action, idempotencyKey, effect, argsDigest, now, now);
      return { deduplicated: false, entry: mapToolWalRow(byId.get(walId)) };
    });
  }

  function resolveToolWal(/** @type {any} */ walId, /** @type {{ status: any, resultSummary?: any }} */ { status, resultSummary = null }, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const cleanStatus = trimStr(status);
    if (!TOOL_WAL_STATUSES.includes(cleanStatus) || cleanStatus === 'intent') {
      throw new BotWorkError('invalid_argument', 'tool_wal resolve status must be committed, failed, or unknown');
    }
    const info = db.prepare('UPDATE tool_wal SET status = ?, result_summary = ?, updated_at = ? WHERE wal_id = ?')
      .run(cleanStatus, resultSummary === null ? null : String(resultSummary), now, String(walId));
    return Number(info.changes ?? 0) === 0 ? null : mapToolWalRow(byId.get(String(walId)));
  }

  function listToolWal({ botId = null, sessionId = null, status = null, limit = 100 } = {}) {
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['session_id = ?', sessionId ? String(sessionId) : null],
      ['status = ?', status ? String(status) : null],
    ]);
    return db.prepare(`SELECT * FROM tool_wal ${whereSql} ORDER BY updated_at DESC LIMIT ?`)
      .all(...params, clampLimit(limit, 100)).map(mapToolWalRow);
  }

  function markStaleToolWalUnknown(now = Date.now()) {
    return withTransaction(db, () => {
      const walIds = db.prepare("SELECT wal_id FROM tool_wal WHERE status = 'intent'").all().map((r) => String(r.wal_id));
      if (walIds.length > 0) db.prepare("UPDATE tool_wal SET status = 'unknown', updated_at = ? WHERE status = 'intent'").run(now);
      return { count: walIds.length, walIds };
    });
  }

  function pruneToolWal(olderThanMs = 7 * 86_400_000, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const retentionMs = Math.max(MIN_TOOL_WAL_PRUNE_RETENTION_MS, numOr(olderThanMs, 7 * 86_400_000));
    const cutoff = now - retentionMs;
    return Number(
      db.prepare("DELETE FROM tool_wal WHERE status IN ('committed','failed','unknown') AND updated_at < ?")
        .run(cutoff).changes ?? 0,
    );
  }

  return {
    appendToolWalIntent, resolveToolWal,
    getToolWal: (/** @type {any} */ walId) => mapToolWalRow(byId.get(String(walId))),
    getToolWalByIdempotencyKey: (/** @type {any} */ botId, /** @type {any} */ key) => mapToolWalRow(byIdem.get(String(botId), String(key))),
    listToolWal, markStaleToolWalUnknown, pruneToolWal,
  };
}

/** @param {any} input */
function parseAdoptCrewInput(input) {
  const sessionId = trimStr(input?.sessionId);
  const botId = trimStr(input?.botId);
  if (!sessionId || !botId) throw new BotWorkError('invalid_argument', 'sessionId and botId are required');
  const hasExpectedEpoch = input?.expectedEpoch !== undefined && input?.expectedEpoch !== null;
  const expectedEpoch = hasExpectedEpoch ? Number(input.expectedEpoch) : null;
  if (hasExpectedEpoch && (!Number.isInteger(expectedEpoch) || /** @type {number} */ (expectedEpoch) <= 0)) {
    throw new BotWorkError('invalid_argument', 'expectedEpoch must be a positive integer');
  }
  return {
    sessionId, botId,
    workspaceId: trimStr(input?.workspaceId) || null,
    cwd: trimStr(input?.cwd) || null,
    title: trimStr(input?.title) || null,
    role: trimStr(input?.role) || 'crew',
    hasExpectedEpoch, expectedEpoch,
  };
}

/** @param {import('node:sqlite').DatabaseSync} db */
export function createCrewAdoptionAccess(db) {
  const bySession = db.prepare('SELECT * FROM crew_adoptions WHERE session_id = ?');

  /** @param {ReturnType<typeof parseAdoptCrewInput>} parsed @param {number} now */
  function insertFreshAdoption(parsed, now) {
    if (parsed.hasExpectedEpoch) {
      throw new BotWorkError('membership_epoch_mismatch', `Session ${parsed.sessionId} has no prior adoption epoch`, {
        sessionId: parsed.sessionId, expectedEpoch: parsed.expectedEpoch,
      });
    }
    db.prepare(
      `INSERT INTO crew_adoptions (session_id, bot_id, workspace_id, cwd, title, role, status, membership_epoch, adopted_at, released_at)
       VALUES (?, ?, ?, ?, ?, ?, 'active', 1, ?, NULL)`,
    ).run(parsed.sessionId, parsed.botId, parsed.workspaceId, parsed.cwd, parsed.title, parsed.role, now);
    return mapCrewAdoptionRow(bySession.get(parsed.sessionId));
  }

  /**
   * Adopt a session with strict ownership & `membership_epoch` governance:
   * - Active adoption owned by another bot is REJECTED (prevents cross-bot hijacking).
   * - Re-adoption after explicit release increments `membership_epoch` atomically.
   * @param {any} input
   * @param {number} [now]
   */
  function adoptCrewSession(input, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const parsed = parseAdoptCrewInput(input);
    const { sessionId, botId, workspaceId, cwd, title, role, hasExpectedEpoch, expectedEpoch } = parsed;

    return withTransaction(db, () => {
      const existing = bySession.get(sessionId);
      if (!existing) return insertFreshAdoption(parsed, now);

      const currentEpoch = Number(existing.membership_epoch ?? 1);
      if (hasExpectedEpoch && currentEpoch !== expectedEpoch) {
        throw new BotWorkError('membership_epoch_mismatch', `Crew session ${sessionId} epoch mismatch`, {
          sessionId, expectedEpoch, currentEpoch,
        });
      }

      if (existing.status === 'active') {
        if (existing.bot_id !== botId) {
          throw new BotWorkError('crew_session_owned', `Crew session ${sessionId} is actively owned by another bot (${existing.bot_id})`, {
            sessionId, ownerBotId: existing.bot_id, requestedBotId: botId, membershipEpoch: currentEpoch,
          });
        }
        db.prepare(
          `UPDATE crew_adoptions
           SET workspace_id = ?, cwd = ?, title = ?, role = ?, adopted_at = ?
           WHERE session_id = ? AND bot_id = ? AND status = 'active' AND membership_epoch = ?`,
        ).run(workspaceId, cwd, title, role, now, sessionId, botId, currentEpoch);
        return mapCrewAdoptionRow(bySession.get(sessionId));
      }

      const info = db.prepare(
        `UPDATE crew_adoptions
         SET bot_id = ?, workspace_id = ?, cwd = ?, title = ?, role = ?, status = 'active',
             membership_epoch = membership_epoch + 1, adopted_at = ?, released_at = NULL
         WHERE session_id = ? AND status = 'released' AND membership_epoch = ?`,
      ).run(botId, workspaceId, cwd, title, role, now, sessionId, currentEpoch);
      if (Number(info.changes ?? 0) === 0) {
        throw new BotWorkError('membership_epoch_mismatch', `Concurrent crew adoption update on ${sessionId}`, { sessionId, currentEpoch });
      }
      return mapCrewAdoptionRow(bySession.get(sessionId));
    });
  }

  /**
   * Release an active crew adoption conditionally by `(sessionId, botId?, membershipEpoch?)`
   * to prevent lease ABA across re-adoptions.
   * @param {any} sessionId
   * @param {number | { botId?: string, membershipEpoch?: number, expectedEpoch?: number, now?: number }} [nowOrOptions]
   * @param {{ botId?: string, membershipEpoch?: number, expectedEpoch?: number, now?: number }} [extraOptions]
   */
  function releaseCrewSession(sessionId, nowOrOptions = Date.now(), extraOptions = undefined) {
    assertDatabaseWritable(db, 'db_read_only');
    const opts = (nowOrOptions && typeof nowOrOptions === 'object')
      ? nowOrOptions
      : { now: typeof nowOrOptions === 'number' ? nowOrOptions : Date.now(), ...(extraOptions ?? {}) };
    const now = Number.isFinite(opts.now) ? Number(opts.now) : Date.now();
    const sid = String(sessionId);
    const botId = opts.botId !== undefined && opts.botId !== null ? trimStr(opts.botId) : null;
    const rawEpoch = opts.membershipEpoch ?? opts.expectedEpoch;
    const hasEpoch = rawEpoch !== undefined && rawEpoch !== null;
    const epoch = hasEpoch ? Number(rawEpoch) : null;
    if (hasEpoch && (!Number.isInteger(epoch) || /** @type {number} */ (epoch) <= 0)) {
      throw new BotWorkError('invalid_argument', 'membershipEpoch must be a positive integer');
    }

    const clauses = ["session_id = ?", "status = 'active'"];
    const params = [now, sid];
    if (botId) { clauses.push('bot_id = ?'); params.push(botId); }
    if (hasEpoch) { clauses.push('membership_epoch = ?'); params.push(/** @type {number} */ (epoch)); }

    const info = db.prepare(`UPDATE crew_adoptions SET status = 'released', released_at = ? WHERE ${clauses.join(' AND ')}`).run(...params);
    return Number(info.changes ?? 0) === 0 ? null : mapCrewAdoptionRow(bySession.get(sid));
  }

  function listCrewAdoptions({ botId = null, status = 'active' } = {}) {
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['status = ?', status && status !== 'all' ? String(status) : null],
    ]);
    return db.prepare(`SELECT * FROM crew_adoptions ${whereSql} ORDER BY adopted_at DESC`).all(...params).map(mapCrewAdoptionRow);
  }

  return {
    adoptCrewSession, releaseCrewSession,
    getCrewAdoption: (/** @type {any} */ sessionId) => mapCrewAdoptionRow(bySession.get(String(sessionId))),
    listCrewAdoptions,
  };
}
