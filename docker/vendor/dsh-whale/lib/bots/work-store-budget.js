/**
 * Budget and usage SQLite accessors (`bot_budgets`, `bot_usage_daily`, `bot_usage_events`).
 * Re-exported by `work-store-governance.js`.
 */
import crypto from 'node:crypto';
import { assertDatabaseWritable, withTransaction } from './db.js';
import { BotWorkError, trimStr } from './work-store-helpers.js';

/** @param {unknown} value @param {number} [fallback] */
const numOr = (value, fallback = 0) => (typeof value === 'number' && Number.isFinite(value) ? value : fallback);

/** @param {unknown} value */
const nullableNum = (value) => {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
};

/** @param {Array<[string, any]>} filters */
function buildWhere(filters) {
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
const mapBudgetRow = (row) => (row ? {
  botId: row.bot_id, dailyLimitUsd: row.daily_limit_usd ?? null,
  monthlyLimitUsd: row.monthly_limit_usd ?? null,
  dailyLimitTokens: row.daily_limit_tokens ?? null, offPeakOnly: Boolean(row.off_peak_only),
  pauseOnExceed: Boolean(row.pause_on_exceed), alertThresholdPct: row.alert_threshold_pct,
  updatedAt: row.updated_at,
} : null);

/** @param {any} row */
const mapReservationRow = (row) => (row ? {
  reservationId: row.reservation_id,
  botId: row.bot_id,
  dispatchId: row.dispatch_id,
  reservedUsd: Number(row.reserved_usd ?? 0),
  settledUsd: row.settled_usd !== null && row.settled_usd !== undefined ? Number(row.settled_usd) : null,
  status: row.status,
  createdAt: row.created_at,
  updatedAt: row.updated_at,
} : null);

/** @param {any} row */
const mapUsageDailyRow = (row) => (row ? {
  dayUtc: row.day_utc, botId: row.bot_id, sourceKind: row.source_kind,
  inputTokens: row.input_tokens, cacheReadTokens: row.cache_read_tokens,
  cacheWriteTokens: row.cache_write_tokens, outputTokens: row.output_tokens,
  costUsd: row.cost_usd, peakCostUsd: row.peak_cost_usd,
  offPeakCostUsd: row.off_peak_cost_usd,
  unknownCostEvents: Number(row.unknown_cost_events ?? 0),
  updatedAt: row.updated_at,
} : null);

/** @param {any} row */
const mapUsageEventRow = (row) => (row ? {
  usageEventId: row.usage_event_id, dayUtc: row.day_utc, botId: row.bot_id, sourceKind: row.source_kind,
  modelId: row.model_id ?? null, matchedModel: row.matched_model ?? null, occurredAt: row.occurred_at,
  inputTokens: row.input_tokens, cacheReadTokens: row.cache_read_tokens,
  cacheWriteTokens: row.cache_write_tokens, outputTokens: row.output_tokens,
  costUsd: row.cost_usd ?? null, costKnown: Boolean(row.cost_known), isPeak: Boolean(row.is_peak),
  createdAt: row.created_at,
} : null);

/** @param {import('node:sqlite').DatabaseSync} db */
export function createBudgetAccess(db) {
  const selectBudget = db.prepare('SELECT * FROM bot_budgets WHERE bot_id = ?');
  const selectUsage = db.prepare('SELECT * FROM bot_usage_daily WHERE day_utc = ? AND bot_id = ? AND source_kind = ?');
  const selectUsageEvent = db.prepare('SELECT * FROM bot_usage_events WHERE usage_event_id = ?');
  const selectReservationById = db.prepare('SELECT * FROM bot_budget_reservations WHERE reservation_id = ?');
  const selectReservationByDispatch = db.prepare('SELECT * FROM bot_budget_reservations WHERE dispatch_id = ?');
  const sumActiveReservationsStmt = db.prepare(
    "SELECT coalesce(sum(reserved_usd), 0) AS total_reserved, count(*) AS cnt FROM bot_budget_reservations WHERE bot_id = ? AND status = 'reserved'",
  );
  const insertUsageEventIgnore = db.prepare(`
    INSERT OR IGNORE INTO bot_usage_events (
      usage_event_id, day_utc, bot_id, source_kind, model_id, matched_model, occurred_at,
      input_tokens, cache_read_tokens, cache_write_tokens, output_tokens,
      cost_usd, cost_known, is_peak, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  /** @param {any} cur @param {any} patch */
  function resolveBudgetPatchValues(cur, patch) {
    const usd = patch.dailyLimitUsd !== undefined ? nullableNum(patch.dailyLimitUsd) : (cur?.dailyLimitUsd ?? null);
    const monthlyUsd = patch.monthlyLimitUsd !== undefined ? nullableNum(patch.monthlyLimitUsd) : (cur?.monthlyLimitUsd ?? null);
    const tokRaw = patch.dailyLimitTokens !== undefined ? nullableNum(patch.dailyLimitTokens) : (cur?.dailyLimitTokens ?? null);
    const tokens = tokRaw === null ? null : Math.max(0, Math.trunc(tokRaw));
    const offPeakOnly = (patch.offPeakOnly !== undefined ? Boolean(patch.offPeakOnly) : Boolean(cur?.offPeakOnly)) ? 1 : 0;
    const pauseOnExceed = (patch.pauseOnExceed !== undefined ? Boolean(patch.pauseOnExceed) : (cur?.pauseOnExceed !== false)) ? 1 : 0;
    const alertPct = Math.min(100, Math.max(1, Math.trunc(numOr(patch.alertThresholdPct, cur?.alertThresholdPct ?? 80))));
    return { usd, monthlyUsd, tokens, offPeakOnly, pauseOnExceed, alertPct };
  }

  function setBotBudget(/** @type {any} */ botId, patch = /** @type {any} */ ({}), now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const id = trimStr(botId);
    if (!id) throw new BotWorkError('invalid_argument', 'botId is required');
    const v = resolveBudgetPatchValues(mapBudgetRow(selectBudget.get(id)), patch);
    db.prepare(
      `INSERT INTO bot_budgets (bot_id, daily_limit_usd, monthly_limit_usd, daily_limit_tokens, off_peak_only, pause_on_exceed, alert_threshold_pct, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(bot_id) DO UPDATE SET daily_limit_usd = excluded.daily_limit_usd, monthly_limit_usd = excluded.monthly_limit_usd,
         daily_limit_tokens = excluded.daily_limit_tokens, off_peak_only = excluded.off_peak_only,
         pause_on_exceed = excluded.pause_on_exceed, alert_threshold_pct = excluded.alert_threshold_pct, updated_at = excluded.updated_at`,
    ).run(id, v.usd, v.monthlyUsd, v.tokens, v.offPeakOnly, v.pauseOnExceed, v.alertPct, now);
    return mapBudgetRow(selectBudget.get(id));
  }

  function upsertBotUsageDaily(/** @type {any} */ input, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const dayUtc = trimStr(input?.dayUtc);
    const botId = trimStr(input?.botId);
    const sourceKind = trimStr(input?.sourceKind || 'bot_chats');
    if (!dayUtc || !botId || !sourceKind) throw new BotWorkError('invalid_argument', 'dayUtc, botId, and sourceKind are required');
    const add = input?.mode === 'add';
    const cols = ['input_tokens', 'cache_read_tokens', 'cache_write_tokens', 'output_tokens', 'cost_usd', 'peak_cost_usd', 'off_peak_cost_usd', 'unknown_cost_events'];
    const setSql = `${cols.map((c) => `${c} = ${add ? `${c} + ` : ''}excluded.${c}`).join(', ')}, updated_at = excluded.updated_at`;
    const unknownDelta = Math.max(0, Math.trunc(numOr(input.unknownCostEvents, input.costKnown === false ? 1 : 0)));
    db.prepare(
      `INSERT INTO bot_usage_daily (day_utc, bot_id, source_kind, ${cols.join(', ')}, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(day_utc, bot_id, source_kind) DO UPDATE SET ${setSql}`,
    ).run(
      dayUtc, botId, sourceKind,
      Math.max(0, Math.trunc(numOr(input.inputTokens))), Math.max(0, Math.trunc(numOr(input.cacheReadTokens))),
      Math.max(0, Math.trunc(numOr(input.cacheWriteTokens))), Math.max(0, Math.trunc(numOr(input.outputTokens))),
      Math.max(0, numOr(input.costUsd)), Math.max(0, numOr(input.peakCostUsd)), Math.max(0, numOr(input.offPeakCostUsd)),
      unknownDelta, now,
    );
    return mapUsageDailyRow(selectUsage.get(dayUtc, botId, sourceKind));
  }

  /** @param {any} src */
  function parseUsageEventCost(src) {
    const costKnown = src.costKnown !== false && src.costUsd !== null && Number.isFinite(Number(src.costUsd));
    const costUsd = costKnown ? Math.max(0, Number(src.costUsd)) : null;
    const isPeak = Boolean(src.isPeak);
    const peakCostUsd = costKnown ? Math.max(0, Number(src.peakCostUsd ?? (isPeak ? costUsd : 0)) || 0) : 0;
    const offPeakCostUsd = costKnown ? Math.max(0, Number(src.offPeakCostUsd ?? (isPeak ? 0 : costUsd)) || 0) : 0;
    return { costKnown, costUsd, isPeak, peakCostUsd, offPeakCostUsd };
  }

  /** @param {any} input @param {number} now */
  function parseUsageEventInput(input, now) {
    const src = input && typeof input === 'object' ? input : {};
    const dayUtc = trimStr(src.dayUtc);
    const botId = trimStr(src.botId);
    const sourceKind = trimStr(src.sourceKind) || 'bot_chats';
    if (!dayUtc || !botId || !sourceKind) {
      throw new BotWorkError('invalid_argument', 'dayUtc, botId, and sourceKind are required');
    }
    return {
      usageEventId: trimStr(src.usageEventId),
      dayUtc, botId, sourceKind,
      modelId: trimStr(src.modelId) || null,
      matchedModel: trimStr(src.matchedModel) || null,
      occurredAt: Number.isFinite(src.occurredAt) ? Math.trunc(src.occurredAt) : now,
      ...parseUsageEventCost(src),
      inputTokens: Math.max(0, Math.trunc(numOr(src.inputTokens))),
      cacheReadTokens: Math.max(0, Math.trunc(numOr(src.cacheReadTokens))),
      cacheWriteTokens: Math.max(0, Math.trunc(numOr(src.cacheWriteTokens))),
      outputTokens: Math.max(0, Math.trunc(numOr(src.outputTokens))),
      mode: src.mode || 'add',
    };
  }

  /** @param {any} input @param {number} [now] */
  function recordBotUsageEventAtomic(input, now = Date.now()) {
    const p = parseUsageEventInput(input, now);
    return withTransaction(db, () => {
      if (p.usageEventId) {
        const info = insertUsageEventIgnore.run(
          p.usageEventId, p.dayUtc, p.botId, p.sourceKind, p.modelId, p.matchedModel, p.occurredAt,
          p.inputTokens, p.cacheReadTokens, p.cacheWriteTokens, p.outputTokens,
          p.costUsd, p.costKnown ? 1 : 0, p.isPeak ? 1 : 0, now,
        );
        if (Number(info.changes ?? 0) === 0) {
          return {
            deduplicated: true,
            event: mapUsageEventRow(selectUsageEvent.get(p.usageEventId)),
            daily: mapUsageDailyRow(selectUsage.get(p.dayUtc, p.botId, p.sourceKind)),
          };
        }
      }
      const daily = upsertBotUsageDaily({
        dayUtc: p.dayUtc, botId: p.botId, sourceKind: p.sourceKind,
        inputTokens: p.inputTokens, cacheReadTokens: p.cacheReadTokens,
        cacheWriteTokens: p.cacheWriteTokens, outputTokens: p.outputTokens,
        costUsd: p.costKnown ? p.costUsd : 0, peakCostUsd: p.peakCostUsd, offPeakCostUsd: p.offPeakCostUsd,
        unknownCostEvents: p.costKnown ? 0 : 1, mode: p.mode,
      }, now);
      return {
        deduplicated: false,
        event: p.usageEventId ? mapUsageEventRow(selectUsageEvent.get(p.usageEventId)) : null,
        daily,
      };
    });
  }

  function listBotUsageDaily({ botId = null, dayUtc = null, fromDayUtc = null, toDayUtc = null } = {}) {
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['day_utc = ?', dayUtc ? String(dayUtc) : null],
      ['day_utc >= ?', fromDayUtc ? String(fromDayUtc) : null],
      ['day_utc <= ?', toDayUtc ? String(toDayUtc) : null],
    ]);
    return db.prepare(`SELECT * FROM bot_usage_daily ${whereSql} ORDER BY day_utc DESC, bot_id ASC`).all(...params).map(mapUsageDailyRow);
  }

  function sumBotUsageForDay(/** @type {any} */ botId, /** @type {any} */ dayUtc) {
    const row = db.prepare(
      `SELECT coalesce(sum(input_tokens), 0) AS in_tok, coalesce(sum(cache_read_tokens), 0) AS c_read,
              coalesce(sum(cache_write_tokens), 0) AS c_write, coalesce(sum(output_tokens), 0) AS out_tok,
              coalesce(sum(cost_usd), 0) AS cost, coalesce(sum(peak_cost_usd), 0) AS peak,
              coalesce(sum(off_peak_cost_usd), 0) AS off_peak,
              coalesce(sum(unknown_cost_events), 0) AS unk_cnt
       FROM bot_usage_daily WHERE bot_id = ? AND day_utc = ?`,
    ).get(String(botId), String(dayUtc));
    const inputTokens = Number(row?.in_tok ?? 0);
    const cacheReadTokens = Number(row?.c_read ?? 0);
    const cacheWriteTokens = Number(row?.c_write ?? 0);
    const outputTokens = Number(row?.out_tok ?? 0);
    const unknownCostEvents = Number(row?.unk_cnt ?? 0);
    return {
      dayUtc: String(dayUtc), botId: String(botId), inputTokens, cacheReadTokens, cacheWriteTokens, outputTokens,
      totalTokens: inputTokens + cacheReadTokens + cacheWriteTokens + outputTokens,
      costUsd: Number(row?.cost ?? 0), peakCostUsd: Number(row?.peak ?? 0), offPeakCostUsd: Number(row?.off_peak ?? 0),
      unknownCostEvents,
      costKnown: unknownCostEvents === 0,
    };
  }

  /** @param {string} botId @param {string} monthUtc */
  function sumBotUsageForMonth(botId, monthUtc) {
    const prefix = String(monthUtc || '').slice(0, 7);
    const row = db.prepare(
      `SELECT coalesce(sum(input_tokens), 0) AS in_tok, coalesce(sum(cache_read_tokens), 0) AS c_read,
              coalesce(sum(cache_write_tokens), 0) AS c_write, coalesce(sum(output_tokens), 0) AS out_tok,
              coalesce(sum(cost_usd), 0) AS cost, coalesce(sum(peak_cost_usd), 0) AS peak,
              coalesce(sum(off_peak_cost_usd), 0) AS off_peak,
              coalesce(sum(unknown_cost_events), 0) AS unk_cnt
       FROM bot_usage_daily WHERE bot_id = ? AND substr(day_utc, 1, 7) = ?`,
    ).get(String(botId), prefix);
    const inputTokens = Number(row?.in_tok ?? 0);
    const cacheReadTokens = Number(row?.c_read ?? 0);
    const cacheWriteTokens = Number(row?.c_write ?? 0);
    const outputTokens = Number(row?.out_tok ?? 0);
    const unknownCostEvents = Number(row?.unk_cnt ?? 0);
    return {
      monthUtc: prefix, botId: String(botId), inputTokens, cacheReadTokens, cacheWriteTokens, outputTokens,
      totalTokens: inputTokens + cacheReadTokens + cacheWriteTokens + outputTokens,
      costUsd: Number(row?.cost ?? 0), peakCostUsd: Number(row?.peak ?? 0), offPeakCostUsd: Number(row?.off_peak ?? 0),
      unknownCostEvents, costKnown: unknownCostEvents === 0,
    };
  }

  /** @param {string} botId */
  function sumActiveBudgetReservations(botId) {
    const row = sumActiveReservationsStmt.get(String(botId));
    return {
      botId: String(botId),
      totalReservedUsd: Number(row?.total_reserved ?? 0),
      activeCount: Number(row?.cnt ?? 0),
    };
  }

  /** @param {any} input @param {number} [now] */
  function reserveDispatchBudgetAtomic(input, now = Date.now()) {
    const botId = trimStr(input?.botId);
    const dispatchId = trimStr(input?.dispatchId);
    const estimatedUsd = Number(input?.estimatedUsd ?? 0);
    if (!botId || !dispatchId || !Number.isFinite(estimatedUsd) || estimatedUsd < 0) {
      throw new BotWorkError('invalid_argument', 'botId, dispatchId, and non-negative estimatedUsd are required');
    }
    const dayUtc = trimStr(input?.dayUtc) || new Date(now).toISOString().slice(0, 10);
    const monthUtc = trimStr(input?.monthUtc) || dayUtc.slice(0, 7);
    const reservationId = trimStr(input?.reservationId) || `resv-${crypto.randomUUID().slice(0, 12)}`;

    return withTransaction(db, () => {
      const existing = mapReservationRow(selectReservationByDispatch.get(dispatchId));
      if (existing) {
        if (existing.status === 'reserved') {
          return { ok: true, idempotent: true, reservation: existing };
        }
        return {
          ok: false,
          code: 'reservation_already_closed',
          reason: `Budget reservation for dispatch "${dispatchId}" is already ${existing.status}.`,
          reservation: existing,
        };
      }

      const budgetRow = mapBudgetRow(selectBudget.get(botId));
      const dailyLimitUsd = input.dailyLimitUsd !== undefined ? nullableNum(input.dailyLimitUsd) : (budgetRow?.dailyLimitUsd ?? null);
      const monthlyLimitUsd = input.monthlyLimitUsd !== undefined ? nullableNum(input.monthlyLimitUsd) : (budgetRow?.monthlyLimitUsd ?? null);
      const dailyCostUsd = sumBotUsageForDay(botId, dayUtc).costUsd;
      const monthlyCostUsd = sumBotUsageForMonth(botId, monthUtc).costUsd;
      const inFlightReservedUsd = sumActiveBudgetReservations(botId).totalReservedUsd;

      if (dailyLimitUsd !== null && dailyLimitUsd >= 0) {
        const projectedDaily = dailyCostUsd + inFlightReservedUsd + estimatedUsd;
        if (dailyLimitUsd === 0 || dailyCostUsd >= dailyLimitUsd || projectedDaily > dailyLimitUsd + 1e-9) {
          return {
            ok: false, code: 'budget_exceeded', gate: 'daily',
            reason: `Daily budget exceeded: spent $${dailyCostUsd.toFixed(4)} + reserved $${inFlightReservedUsd.toFixed(4)} + requested $${estimatedUsd.toFixed(4)} > limit $${dailyLimitUsd.toFixed(4)}.`,
            dailyCostUsd, monthlyCostUsd, inFlightReservedUsd, requestedUsd: estimatedUsd, dailyLimitUsd, monthlyLimitUsd,
          };
        }
      }

      if (monthlyLimitUsd !== null && monthlyLimitUsd >= 0) {
        const projectedMonthly = monthlyCostUsd + inFlightReservedUsd + estimatedUsd;
        if (monthlyLimitUsd === 0 || monthlyCostUsd >= monthlyLimitUsd || projectedMonthly > monthlyLimitUsd + 1e-9) {
          return {
            ok: false, code: 'budget_exceeded', gate: 'monthly',
            reason: `Monthly budget exceeded: spent $${monthlyCostUsd.toFixed(4)} + reserved $${inFlightReservedUsd.toFixed(4)} + requested $${estimatedUsd.toFixed(4)} > limit $${monthlyLimitUsd.toFixed(4)}.`,
            dailyCostUsd, monthlyCostUsd, inFlightReservedUsd, requestedUsd: estimatedUsd, dailyLimitUsd, monthlyLimitUsd,
          };
        }
      }

      db.prepare(`
        INSERT INTO bot_budget_reservations (
          reservation_id, bot_id, dispatch_id, reserved_usd, settled_usd, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, NULL, 'reserved', ?, ?)
      `).run(reservationId, botId, dispatchId, estimatedUsd, now, now);
      return { ok: true, idempotent: false, reservation: mapReservationRow(selectReservationByDispatch.get(dispatchId)) };
    });
  }

  /** @param {any} input @param {any} existing @param {string} usageEventId @param {string} dayUtc @param {number} occurredAt @param {number} actualUsd */
  function buildSettleUsagePayload(input, existing, usageEventId, dayUtc, occurredAt, actualUsd) {
    return {
      usageEventId, dayUtc, botId: existing.botId,
      sourceKind: trimStr(input?.sourceKind) || 'dsh-bots:worker',
      modelId: trimStr(input?.modelId) || null,
      matchedModel: trimStr(input?.matchedModel) || null,
      occurredAt,
      inputTokens: input?.inputTokens ?? 0,
      cacheReadTokens: input?.cacheReadTokens ?? 0,
      cacheWriteTokens: input?.cacheWriteTokens ?? 0,
      outputTokens: input?.outputTokens ?? 0,
      costUsd: actualUsd,
      costKnown: input?.costKnown !== false,
      isPeak: Boolean(input?.isPeak),
      peakCostUsd: input?.peakCostUsd,
      offPeakCostUsd: input?.offPeakCostUsd,
      mode: 'add',
    };
  }

  /** @param {any} input @param {number} [now] */
  function settleDispatchBudgetAtomic(input, now = Date.now()) {
    const dispatchId = trimStr(input?.dispatchId);
    const usageEventId = trimStr(input?.usageEventId);
    const actualUsd = Number(input?.actualUsd ?? input?.costUsd ?? 0);
    if (!dispatchId || !usageEventId || !Number.isFinite(actualUsd) || actualUsd < 0) {
      throw new BotWorkError('invalid_argument', 'dispatchId, usageEventId, and non-negative actualUsd are required');
    }
    const occurredAt = Number.isFinite(input?.occurredAt) ? Math.trunc(Number(input.occurredAt)) : now;
    const dayUtc = trimStr(input?.dayUtc) || new Date(occurredAt).toISOString().slice(0, 10);

    return withTransaction(db, () => {
      const existing = mapReservationRow(selectReservationByDispatch.get(dispatchId));
      if (!existing) {
        return { ok: false, code: 'reservation_not_found', reason: `No budget reservation found for dispatch "${dispatchId}".`, reservation: null };
      }
      if (existing.status === 'settled') {
        return { ok: true, idempotent: true, deduplicated: true, reservation: existing, event: mapUsageEventRow(selectUsageEvent.get(usageEventId)) };
      }
      if (existing.status !== 'reserved') {
        return { ok: false, code: 'reservation_already_released', reason: `Cannot settle released reservation for dispatch "${dispatchId}".`, reservation: existing };
      }
      const usageRes = recordBotUsageEventAtomic(buildSettleUsagePayload(input, existing, usageEventId, dayUtc, occurredAt, actualUsd), now);
      db.prepare("UPDATE bot_budget_reservations SET settled_usd = ?, status = 'settled', updated_at = ? WHERE dispatch_id = ? AND status = 'reserved'")
        .run(actualUsd, now, dispatchId);
      return {
        ok: true, idempotent: false, deduplicated: usageRes.deduplicated,
        reservation: mapReservationRow(selectReservationByDispatch.get(dispatchId)),
        usage: usageRes.daily, event: usageRes.event,
      };
    });
  }

  /** @param {any} input @param {number} [now] */
  function releaseDispatchBudgetAtomic(input, now = Date.now()) {
    const dispatchId = typeof input === 'string' ? trimStr(input) : trimStr(input?.dispatchId);
    if (!dispatchId) throw new BotWorkError('invalid_argument', 'dispatchId is required to release budget reservation');
    return withTransaction(db, () => {
      const existing = mapReservationRow(selectReservationByDispatch.get(dispatchId));
      if (!existing) return { ok: true, released: false, alreadyMissing: true, idempotent: false, reservation: null };
      if (existing.status === 'released') return { ok: true, released: false, idempotent: true, reservation: existing };
      if (existing.status === 'settled') {
        return {
          ok: false, released: false, code: 'reservation_already_settled',
          reason: `Budget reservation for dispatch "${dispatchId}" is already settled.`,
          reservation: existing,
        };
      }
      db.prepare("UPDATE bot_budget_reservations SET status = 'released', updated_at = ? WHERE dispatch_id = ? AND status = 'reserved'")
        .run(now, dispatchId);
      return { ok: true, released: true, idempotent: false, reservation: mapReservationRow(selectReservationByDispatch.get(dispatchId)) };
    });
  }

  /** @param {{ botId?: string | null, status?: string | null }} [filters] */
  function listBudgetReservations({ botId = null, status = null } = {}) {
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['status = ?', status ? String(status) : null],
    ]);
    return db.prepare(`SELECT * FROM bot_budget_reservations ${whereSql} ORDER BY created_at DESC`).all(...params).map(mapReservationRow);
  }

  return {
    getBotBudget: (/** @type {any} */ botId) => mapBudgetRow(selectBudget.get(String(botId))),
    setBotBudget,
    deleteBotBudget: (/** @type {any} */ botId) => {
      assertDatabaseWritable(db, 'db_read_only');
      return Number(db.prepare('DELETE FROM bot_budgets WHERE bot_id = ?').run(String(botId)).changes ?? 0) > 0;
    },
    listBotBudgets: () => db.prepare('SELECT * FROM bot_budgets ORDER BY bot_id ASC').all().map(mapBudgetRow),
    upsertBotUsageDaily, recordBotUsageEventAtomic,
    getBotUsageEvent: (/** @type {any} */ usageEventId) => mapUsageEventRow(selectUsageEvent.get(trimStr(usageEventId))),
    listBotUsageDaily, sumBotUsageForDay, sumBotUsageForMonth,
    sumActiveBudgetReservations,
    reserveDispatchBudgetAtomic,
    settleDispatchBudgetAtomic,
    releaseDispatchBudgetAtomic,
    getBudgetReservationById: (/** @type {any} */ reservationId) => mapReservationRow(selectReservationById.get(trimStr(reservationId))),
    getBudgetReservationByDispatch: (/** @type {any} */ dispatchId) => mapReservationRow(selectReservationByDispatch.get(trimStr(dispatchId))),
    listBudgetReservations,
  };
}
