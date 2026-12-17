/**
 * SQLite persistence accessors for the unified Execution Engine:
 * - `bot_executions` (idempotent dispatch reservation, atomic per-bot quota, conditional settlement)
 * - `bot_worktrees` (DB-backed worktree ownership and retryable `cleanup_pending` state)
 * - `bot_wake_outbox` (persistent parent-Bot wake queue on worker settlement)
 */
import crypto from 'node:crypto';
import { BOT_WORKER_MAX_CONCURRENCY } from '../../src/shared/bot-types.js';
import { assertDatabaseWritable, withTransaction } from './db.js';
import { BotWorkError, mapWorkRow, trimStr, validateCloseReason } from './work-store-helpers.js';
import { buildWhere, clampLimit } from './work-store-governance.js';

export const ACTIVE_EXECUTION_STATES = Object.freeze(['queued', 'preparing', 'running', 'verifying']);
export const PARKED_EXECUTION_STATE = 'parked';
export const LIVE_EXECUTION_STATES = Object.freeze([...ACTIVE_EXECUTION_STATES, PARKED_EXECUTION_STATE]);
export const TERMINAL_EXECUTION_STATES = Object.freeze(['succeeded', 'failed', 'stopped', 'canceled']);
export const EXECUTION_STATES = Object.freeze([...LIVE_EXECUTION_STATES, ...TERMINAL_EXECUTION_STATES]);
export const WORKTREE_RECORD_STATUSES = Object.freeze(['active', 'retained', 'cleanup_pending', 'cleaned']);

/** @param {string | null | undefined} raw @param {any} fallback */
function safeParseJson(raw, fallback) {
  if (!raw) return fallback;
  try { return JSON.parse(String(raw)); } catch { return fallback; }
}

/** @param {any} row */
function mapExecutionMultimachineFields(row) {
  return {
    requestId: row.request_id ?? null,
    machineKind: row.machine_kind ?? 'local',
    machineId: row.machine_id ?? null,
    machineSize: row.machine_size ?? null,
    intoMode: row.into_mode ?? (row.isolated_worktree ? 'new-worktree' : 'same-folder'),
    parkedReason: row.parked_reason ?? null,
    parkedCheckpoint: safeParseJson(row.parked_checkpoint_json, null),
    parkedDeadline: row.parked_deadline ?? null,
    budgetReservationId: row.budget_reservation_id ?? null,
  };
}

/** @param {any} row */
function mapExecutionRow(row) {
  if (!row) return null;
  return {
    executionId: row.execution_id,
    dispatchId: row.dispatch_id,
    botId: row.bot_id,
    parentSessionId: row.parent_session_id,
    workerSessionId: row.worker_session_id ?? null,
    itemUid: row.item_uid ?? null,
    attemptEpoch: Number(row.attempt_epoch ?? 1),
    state: row.state,
    specDigest: row.spec_digest,
    spec: safeParseJson(row.spec_json, null),
    cwd: row.cwd || null,
    originalCwd: row.original_cwd || null,
    isolatedWorktree: Boolean(row.isolated_worktree),
    ...mapExecutionMultimachineFields(row),
    repoRoot: row.repo_root ?? null,
    worktreePath: row.worktree_path ?? null,
    branchName: row.branch_name ?? null,
    baseSha: row.base_sha ?? null,
    treeDigest: row.tree_digest ?? null,
    receipt: safeParseJson(row.receipt_json, null),
    error: row.error ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    settledAt: row.settled_at ?? null,
  };
}

/** @param {any} row */
function mapWorktreeRow(row) {
  if (!row) return null;
  return {
    dispatchId: row.dispatch_id,
    executionId: row.execution_id ?? null,
    botId: row.bot_id ?? null,
    repoRoot: row.repo_root ?? null,
    worktreePath: row.worktree_path,
    branchName: row.branch_name ?? null,
    baseSha: row.base_sha ?? null,
    status: row.status,
    retained: row.status === 'retained',
    cleanupError: row.cleanup_error ?? null,
    cleanupAttempts: Number(row.cleanup_attempts ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/** @param {any} row */
function mapWakeRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    executionId: row.execution_id,
    dispatchId: row.dispatch_id,
    botId: row.bot_id,
    parentSessionId: row.parent_session_id,
    itemUid: row.item_uid ?? null,
    payload: safeParseJson(row.payload_json, {}),
    status: row.status,
    attempts: Number(row.attempts ?? 0),
    lastError: row.last_error ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deliveredAt: row.delivered_at ?? null,
  };
}

/** @param {string | string[]} expected */
function normalizeExpectedStates(expected) {
  const arr = Array.isArray(expected) ? expected : [expected];
  const valid = arr.map(trimStr).filter((s) => EXECUTION_STATES.includes(s));
  if (valid.length === 0) {
    throw new BotWorkError('invalid_argument', 'expectedState must contain at least one valid execution state');
  }
  return valid;
}

/** @param {import('node:sqlite').DatabaseSync} db */
function createWorktreeTableAccess(db) {
  const byDispatch = db.prepare('SELECT * FROM bot_worktrees WHERE dispatch_id = ?');

  /** @param {any} input @param {number} [now] */
  function upsertWorktreeRecord(input, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const dispatchId = trimStr(input?.dispatchId);
    const worktreePath = trimStr(input?.worktreePath);
    if (!dispatchId || !worktreePath) {
      throw new BotWorkError('invalid_argument', 'dispatchId and worktreePath are required for worktree record');
    }
    const status = trimStr(input?.status || 'active');
    if (!WORKTREE_RECORD_STATUSES.includes(status)) {
      throw new BotWorkError('invalid_argument', `Invalid worktree status: ${status}`);
    }
    db.prepare(`
      INSERT INTO bot_worktrees (
        dispatch_id, execution_id, bot_id, repo_root, worktree_path, branch_name, base_sha,
        status, cleanup_error, cleanup_attempts, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)
      ON CONFLICT(dispatch_id) DO UPDATE SET
        execution_id = coalesce(excluded.execution_id, bot_worktrees.execution_id),
        bot_id = coalesce(excluded.bot_id, bot_worktrees.bot_id),
        repo_root = coalesce(excluded.repo_root, bot_worktrees.repo_root),
        worktree_path = excluded.worktree_path,
        branch_name = coalesce(excluded.branch_name, bot_worktrees.branch_name),
        base_sha = coalesce(excluded.base_sha, bot_worktrees.base_sha),
        status = excluded.status,
        cleanup_error = CASE WHEN excluded.status = 'cleaned' THEN NULL ELSE bot_worktrees.cleanup_error END,
        updated_at = excluded.updated_at
    `).run(
      dispatchId,
      trimStr(input.executionId) || null,
      trimStr(input.botId) || null,
      trimStr(input.repoRoot) || null,
      worktreePath,
      trimStr(input.branchName) || null,
      trimStr(input.baseSha) || null,
      status,
      now,
      now,
    );
    return mapWorktreeRow(byDispatch.get(dispatchId));
  }

  /** @param {string} dispatchId @param {number} [now] */
  function markWorktreeRetained(dispatchId, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const id = trimStr(dispatchId);
    if (!id) return null;
    db.prepare("UPDATE bot_worktrees SET status = 'retained', updated_at = ? WHERE dispatch_id = ?").run(now, id);
    return mapWorktreeRow(byDispatch.get(id));
  }

  /** @param {string} dispatchId @param {string} errorMsg @param {number} [now] */
  function markWorktreeCleanupPending(dispatchId, errorMsg, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const id = trimStr(dispatchId);
    if (!id) return null;
    db.prepare(`
      UPDATE bot_worktrees
      SET status = 'cleanup_pending', cleanup_error = ?, cleanup_attempts = cleanup_attempts + 1, updated_at = ?
      WHERE dispatch_id = ?
    `).run(String(errorMsg || 'cleanup_failed').slice(0, 1000), now, id);
    return mapWorktreeRow(byDispatch.get(id));
  }

  /** @param {string} dispatchId @param {number} [now] */
  function markWorktreeCleaned(dispatchId, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const id = trimStr(dispatchId);
    if (!id) return null;
    db.prepare("UPDATE bot_worktrees SET status = 'cleaned', cleanup_error = NULL, updated_at = ? WHERE dispatch_id = ?")
      .run(now, id);
    return mapWorktreeRow(byDispatch.get(id));
  }

  /** @param {{ status?: string | string[] | null, botId?: string | null, limit?: number }} [filters] */
  function listWorktreeRecords({ status = null, botId = null, limit = 200 } = {}) {
    const statusList = Array.isArray(status) ? status.map(trimStr).filter(Boolean) : null;
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['status = ?', typeof status === 'string' && status ? status : null],
      ['status IN (SELECT value FROM json_each(?))', statusList && statusList.length > 0 ? JSON.stringify(statusList) : null],
    ]);
    return db.prepare(`SELECT * FROM bot_worktrees ${whereSql} ORDER BY updated_at DESC LIMIT ?`)
      .all(...params, clampLimit(limit, 200)).map(mapWorktreeRow);
  }

  return {
    upsertWorktreeRecord,
    getWorktreeRecord: (/** @type {string} */ dispatchId) => mapWorktreeRow(byDispatch.get(trimStr(dispatchId))),
    markWorktreeRetained,
    markWorktreeCleanupPending,
    markWorktreeCleaned,
    listWorktreeRecords,
  };
}

/** @param {import('node:sqlite').DatabaseSync} db */
function createWakeOutboxAccess(db) {
  const byId = db.prepare('SELECT * FROM bot_wake_outbox WHERE id = ?');

  /** @param {{ botId?: string | null, status?: string | null, limit?: number }} [filters] */
  function listWakeOutbox({ botId = null, status = 'pending', limit = 100 } = {}) {
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      ['status = ?', status ? String(status) : null],
    ]);
    return db.prepare(`SELECT * FROM bot_wake_outbox ${whereSql} ORDER BY updated_at, created_at LIMIT ?`)
      .all(...params, clampLimit(limit, 100)).map(mapWakeRow);
  }

  /** @param {string} id @param {number} [now] */
  function markWakeDelivered(id, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const info = db.prepare(`
      UPDATE bot_wake_outbox
      SET status = 'delivered', attempts = attempts + 1, last_error = NULL, delivered_at = ?, updated_at = ?
      WHERE id = ? AND status = 'pending'
    `).run(now, now, String(id));
    return Number(info.changes ?? 0) > 0 ? mapWakeRow(byId.get(String(id))) : null;
  }

  /** @param {string} id @param {string} errorMsg @param {{ permanent?: boolean, now?: number }} [opts] */
  function markWakeAttemptFailed(id, errorMsg, { permanent = false, now = Date.now() } = {}) {
    assertDatabaseWritable(db, 'db_read_only');
    const nextStatus = permanent ? 'failed' : 'pending';
    db.prepare(`
      UPDATE bot_wake_outbox
      SET status = ?, attempts = attempts + 1, last_error = ?, updated_at = ?
      WHERE id = ? AND status = 'pending'
    `).run(nextStatus, String(errorMsg || 'wake_failed').slice(0, 1000), now, String(id));
    return mapWakeRow(byId.get(String(id)));
  }

  return {
    listWakeOutbox,
    getWakeOutboxEntry: (/** @type {string} */ id) => mapWakeRow(byId.get(String(id))),
    markWakeDelivered,
    markWakeAttemptFailed,
  };
}

/** @param {import('node:sqlite').DatabaseSync} db */
export function createExecutionStoreAccess(db) {
  const execById = db.prepare('SELECT * FROM bot_executions WHERE execution_id = ?');
  const execByDispatch = db.prepare('SELECT * FROM bot_executions WHERE dispatch_id = ?');
  const execByBotRequest = db.prepare('SELECT * FROM bot_executions WHERE bot_id = ? AND request_id = ?');
  const workByDispatch = db.prepare('SELECT * FROM bot_work WHERE dispatch_id = ? ORDER BY created_at DESC LIMIT 1');
  const selectMaxGen = db.prepare('SELECT coalesce(max(generation), 0) AS max_gen FROM bot_work WHERE bot_id = ? AND source = ? AND external_id = ?');
  const countActiveExecs = db.prepare(
    "SELECT count(*) AS cnt FROM bot_executions WHERE bot_id = ? AND state IN ('queued','preparing','running','verifying','parked')",
  );
  const countLegacyOpenWork = db.prepare(`
    SELECT count(*) AS cnt FROM bot_work w
    WHERE w.bot_id = ? AND w.closed_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM bot_executions e WHERE e.dispatch_id = w.dispatch_id)
  `);

  /** @param {any} input */
  function parseReserveOptionalFields(input) {
    const opt = (/** @type {unknown} */ v) => trimStr(v) || null;
    return {
      maxConcurrency: Math.max(1, Number(input.maxConcurrency) || BOT_WORKER_MAX_CONCURRENCY),
      executionId: trimStr(input.executionId) || `exec-${crypto.randomUUID().slice(0, 12)}`,
      workId: trimStr(input.workId) || crypto.randomUUID(),
      taskId: trimStr(input.taskId) || `task-${crypto.randomUUID().slice(0, 12)}`,
      source: trimStr(input.source) || 'app',
      workerSessionId: opt(input.workerSessionId),
      itemUid: opt(input.itemUid),
      requestId: opt(input.requestId),
      machineKind: trimStr(input.machineKind) || 'local',
      machineId: opt(input.machineId),
      machineSize: opt(input.machineSize),
      intoMode: trimStr(input.intoMode) || (input.isolatedWorktree ? 'new-worktree' : 'same-folder'),
      budgetReservationId: opt(input.budgetReservationId),
      specJson: JSON.stringify(input.spec ?? {}),
      isolatedWorktree: input.isolatedWorktree ? 1 : 0,
      repoRoot: opt(input.repoRoot),
      worktreePath: opt(input.worktreePath),
      branchName: opt(input.branchName),
      baseSha: opt(input.baseSha),
    };
  }

  /** @param {any} input */
  function parseReserveInput(input) {
    const src = input && typeof input === 'object' ? input : {};
    const dispatchId = trimStr(src.dispatchId);
    const botId = trimStr(src.botId);
    const parentSessionId = trimStr(src.parentSessionId);
    const specDigest = trimStr(src.specDigest);
    const cwd = trimStr(src.cwd);
    // Schema v7 stores paths as non-null text. A Space report has no local path.
    const report = src.machineKind === 'cloud' && src.intoMode === 'report';
    if (!dispatchId || !botId || !parentSessionId || !specDigest || (!cwd && !report)) {
      throw new BotWorkError('invalid_argument', 'dispatchId, botId, parentSessionId, specDigest, and a cwd for repository work are required');
    }
    return {
      dispatchId, botId, parentSessionId, specDigest, cwd,
      originalCwd: trimStr(src.originalCwd) || cwd,
      ...parseReserveOptionalFields(src),
    };
  }

  /** @param {any} p @param {number} now */
  function insertReservedRows(p, now) {
    db.prepare(`
      INSERT INTO bot_executions (
        execution_id, dispatch_id, bot_id, parent_session_id, worker_session_id, item_uid,
        attempt_epoch, state, spec_digest, spec_json, cwd, original_cwd, isolated_worktree,
        repo_root, worktree_path, branch_name, base_sha, tree_digest, receipt_json, error,
        created_at, updated_at, settled_at,
        request_id, machine_kind, machine_id, machine_size, into_mode,
        parked_reason, parked_checkpoint_json, parked_deadline, budget_reservation_id
      ) VALUES (?, ?, ?, ?, ?, ?, 1, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?)
    `).run(
      p.executionId, p.dispatchId, p.botId, p.parentSessionId, p.workerSessionId, p.itemUid,
      p.specDigest, p.specJson, p.cwd, p.originalCwd, p.isolatedWorktree,
      p.repoRoot, p.worktreePath, p.branchName, p.baseSha, now, now,
      p.requestId, p.machineKind, p.machineId, p.machineSize, p.intoMode, p.budgetReservationId,
    );
    db.prepare('UPDATE bot_work SET current = 0 WHERE bot_id = ? AND source = ? AND external_id = ? AND current = 1')
      .run(p.botId, p.source, p.parentSessionId);
    const nextGen = Number(selectMaxGen.get(p.botId, p.source, p.parentSessionId)?.max_gen ?? 0) + 1;
    db.prepare(`
      INSERT INTO bot_work (
        id, bot_id, source, external_id, generation, task_id, dispatch_id,
        host, asked_in_app, current, created_at, closed_at, close_reason,
        machine_kind, machine_id, machine_size, into_mode, attempt_epoch, budget_reservation_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, NULL, NULL, ?, ?, ?, ?, 1, ?)
    `).run(
      p.workId, p.botId, p.source, p.parentSessionId, nextGen, p.taskId, p.dispatchId,
      p.machineKind, now, p.machineKind, p.machineId, p.machineSize, p.intoMode, p.budgetReservationId,
    );
  }

  /** @param {any} input @param {number} [now] */
  function reserveExecutionAtomic(input, now = Date.now()) {
    const p = parseReserveInput(input);
    return withTransaction(db, () => {
      if (p.requestId) {
        const byReq = execByBotRequest.get(p.botId, p.requestId);
        if (byReq) {
          if (String(byReq.spec_digest) !== p.specDigest) {
            throw new BotWorkError(
              'request_id_conflict',
              `requestId "${p.requestId}" already bound to a different execution specDigest`,
              {
                requestId: p.requestId,
                existingDispatchId: byReq.dispatch_id,
                existingSpecDigest: byReq.spec_digest,
                specDigest: p.specDigest,
              },
            );
          }
          return {
            idempotent: true,
            execution: mapExecutionRow(byReq),
            work: mapWorkRow(workByDispatch.get(String(byReq.dispatch_id))),
          };
        }
      }
      const existing = execByDispatch.get(p.dispatchId);
      if (existing) {
        return { idempotent: true, execution: mapExecutionRow(existing), work: mapWorkRow(workByDispatch.get(p.dispatchId)) };
      }
      const activeCount = Number(countActiveExecs.get(p.botId)?.cnt ?? 0) + Number(countLegacyOpenWork.get(p.botId)?.cnt ?? 0);
      if (activeCount >= p.maxConcurrency) {
        throw new BotWorkError(
          'worker_concurrency_exceeded',
          `Worker concurrency limit reached (${activeCount}/${p.maxConcurrency}) for bot ${p.botId}`,
          { allowed: false, activeCount, maxConcurrency: p.maxConcurrency },
        );
      }
      insertReservedRows(p, now);
      return { idempotent: false, execution: mapExecutionRow(execById.get(p.executionId)), work: mapWorkRow(workByDispatch.get(p.dispatchId)) };
    });
  }

  /** @param {any} patch */
  function extractTransitionPatchParams(patch) {
    const optStr = (/** @type {unknown} */ v) => (v !== undefined ? (trimStr(v) || null) : null);
    return [
      optStr(patch.workerSessionId),
      optStr(patch.itemUid),
      optStr(patch.cwd),
      patch.isolatedWorktree !== undefined ? (patch.isolatedWorktree ? 1 : 0) : null,
      optStr(patch.repoRoot),
      optStr(patch.worktreePath),
      optStr(patch.branchName),
      optStr(patch.baseSha),
    ];
  }

  /** @param {any} params */
  function transitionExecutionState(params) {
    assertDatabaseWritable(db, 'db_read_only');
    const dispatchId = trimStr(params?.dispatchId);
    const attemptEpoch = Number(params?.attemptEpoch ?? 1);
    const nextState = trimStr(params?.nextState);
    if (!dispatchId || !EXECUTION_STATES.includes(nextState)) {
      throw new BotWorkError('invalid_argument', `Invalid execution transition to ${nextState}`);
    }
    const allowed = normalizeExpectedStates(params?.expectedState);
    const now = Number.isFinite(params?.now) ? params.now : Date.now();
    const placeholders = allowed.map(() => '?').join(', ');
    const info = db.prepare(`
      UPDATE bot_executions
      SET state = ?,
          worker_session_id = coalesce(?, worker_session_id),
          item_uid = coalesce(?, item_uid),
          cwd = coalesce(?, cwd),
          isolated_worktree = coalesce(?, isolated_worktree),
          repo_root = coalesce(?, repo_root),
          worktree_path = coalesce(?, worktree_path),
          branch_name = coalesce(?, branch_name),
          base_sha = coalesce(?, base_sha),
          updated_at = ?
      WHERE dispatch_id = ? AND attempt_epoch = ? AND state IN (${placeholders})
    `).run(nextState, ...extractTransitionPatchParams(params?.patch ?? {}), now, dispatchId, attemptEpoch, ...allowed);
    return { updated: Number(info.changes ?? 0) > 0, execution: mapExecutionRow(execByDispatch.get(dispatchId)) };
  }

  /** @param {any} params */
  function settleExecutionConditional(params) {
    const dispatchId = trimStr(params?.dispatchId);
    const attemptEpoch = Number(params?.attemptEpoch ?? 1);
    const terminalState = trimStr(params?.terminalState);
    if (!dispatchId || !TERMINAL_EXECUTION_STATES.includes(terminalState)) {
      throw new BotWorkError('invalid_argument', `Invalid terminal execution state: ${terminalState}`);
    }
    const allowed = normalizeExpectedStates(params?.expectedState ?? LIVE_EXECUTION_STATES);
    const now = Number.isFinite(params?.now) ? params.now : Date.now();
    const closeReason = validateCloseReason(params?.closeReason || (terminalState === 'succeeded' ? 'task_gone' : 'start_failed'));

    return withTransaction(db, () => {
      const placeholders = allowed.map(() => '?').join(', ');
      const info = db.prepare(`
        UPDATE bot_executions
        SET state = ?,
            tree_digest = ?,
            receipt_json = ?,
            error = ?,
            item_uid = coalesce(?, item_uid),
            parked_deadline = NULL,
            settled_at = ?,
            updated_at = ?
        WHERE dispatch_id = ? AND attempt_epoch = ? AND state IN (${placeholders})
      `).run(
        terminalState,
        params?.treeDigest ? String(params.treeDigest) : null,
        params?.receipt ? JSON.stringify(params.receipt) : null,
        params?.error ? String(params.error).slice(0, 2000) : null,
        params?.itemUid ? trimStr(params.itemUid) : null,
        now,
        now,
        dispatchId,
        attemptEpoch,
        ...allowed,
      );
      if (Number(info.changes ?? 0) === 0) {
        return { settled: false, conflict: true, execution: mapExecutionRow(execByDispatch.get(dispatchId)), wakeEntry: null };
      }

      db.prepare(`
        UPDATE bot_work
        SET current = 0, closed_at = coalesce(closed_at, ?), close_reason = coalesce(close_reason, ?), parked_deadline = NULL
        WHERE dispatch_id = ? AND closed_at IS NULL
      `).run(now, closeReason, dispatchId);

      const execution = mapExecutionRow(execByDispatch.get(dispatchId));
      let wakeEntry = null;
      if (params?.wakePayload && execution) {
        const wakeId = trimStr(params.wakeId) || `wake-${crypto.randomUUID().slice(0, 12)}`;
        db.prepare(`
          INSERT OR IGNORE INTO bot_wake_outbox (
            id, execution_id, dispatch_id, bot_id, parent_session_id, item_uid,
            payload_json, status, attempts, last_error, created_at, updated_at, delivered_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, NULL, ?, ?, NULL)
        `).run(
          wakeId, execution.executionId, execution.dispatchId, execution.botId,
          execution.parentSessionId, execution.itemUid ?? null,
          JSON.stringify(params.wakePayload), now, now,
        );
        const row = db.prepare('SELECT * FROM bot_wake_outbox WHERE dispatch_id = ? AND execution_id = ?')
          .get(execution.dispatchId, execution.executionId);
        wakeEntry = mapWakeRow(row);
      }

      return { settled: true, conflict: false, execution, wakeEntry };
    });
  }

  /** @param {any} params */
  function parkExecutionAtomic(params) {
    assertDatabaseWritable(db, 'db_read_only');
    const dispatchId = trimStr(params?.dispatchId);
    const attemptEpoch = Number(params?.attemptEpoch ?? 1);
    const parkedReason = trimStr(params?.parkedReason || 'node_offline');
    const deadline = Number(params?.parkedDeadline);
    if (!dispatchId || !Number.isFinite(deadline) || deadline <= 0) {
      throw new BotWorkError('invalid_argument', 'dispatchId and positive parkedDeadline are required to park execution');
    }
    const allowed = normalizeExpectedStates(params?.expectedState ?? ACTIVE_EXECUTION_STATES);
    const now = Number.isFinite(params?.now) ? Number(params.now) : Date.now();
    const checkpointJson = params?.checkpoint !== undefined && params?.checkpoint !== null
      ? JSON.stringify(params.checkpoint)
      : null;

    return withTransaction(db, () => {
      const placeholders = allowed.map(() => '?').join(', ');
      const info = db.prepare(`
        UPDATE bot_executions
        SET state = 'parked',
            parked_reason = ?,
            parked_checkpoint_json = ?,
            parked_deadline = ?,
            updated_at = ?
        WHERE dispatch_id = ? AND attempt_epoch = ? AND state IN (${placeholders})
      `).run(parkedReason, checkpointJson, Math.trunc(deadline), now, dispatchId, attemptEpoch, ...allowed);
      if (Number(info.changes ?? 0) === 0) {
        return { parked: false, conflict: true, execution: mapExecutionRow(execByDispatch.get(dispatchId)) };
      }
      db.prepare(`
        UPDATE bot_work
        SET parked_reason = ?, parked_checkpoint_json = ?, parked_deadline = ?, attempt_epoch = ?
        WHERE dispatch_id = ? AND closed_at IS NULL
      `).run(parkedReason, checkpointJson, Math.trunc(deadline), attemptEpoch, dispatchId);
      return { parked: true, conflict: false, execution: mapExecutionRow(execByDispatch.get(dispatchId)) };
    });
  }

  /** @param {any} params */
  function resumeParkedExecutionCas(params) {
    assertDatabaseWritable(db, 'db_read_only');
    const dispatchId = trimStr(params?.dispatchId);
    const expectedAttemptEpoch = Number(params?.expectedAttemptEpoch);
    const nextState = trimStr(params?.nextState || 'running');
    if (!dispatchId || !Number.isInteger(expectedAttemptEpoch) || expectedAttemptEpoch < 1) {
      throw new BotWorkError('invalid_argument', 'dispatchId and positive integer expectedAttemptEpoch are required');
    }
    if (!ACTIVE_EXECUTION_STATES.includes(nextState)) {
      throw new BotWorkError('invalid_argument', `Invalid resume nextState: ${nextState}`);
    }
    const now = Number.isFinite(params?.now) ? Number(params.now) : Date.now();

    return withTransaction(db, () => {
      const info = db.prepare(`
        UPDATE bot_executions
        SET state = ?,
            attempt_epoch = attempt_epoch + ?,
            parked_reason = NULL,
            parked_checkpoint_json = NULL,
            parked_deadline = NULL,
            updated_at = ?
        WHERE dispatch_id = ? AND state = 'parked' AND attempt_epoch = ?
      `).run(nextState, params.reattach ? 0 : 1, now, dispatchId, expectedAttemptEpoch);
      if (Number(info.changes ?? 0) === 0) {
        return { resumed: false, conflict: true, attemptEpoch: null, execution: mapExecutionRow(execByDispatch.get(dispatchId)) };
      }
      const nextEpoch = expectedAttemptEpoch + (params.reattach ? 0 : 1);
      db.prepare(`
        UPDATE bot_work
        SET attempt_epoch = ?, parked_reason = NULL, parked_checkpoint_json = NULL, parked_deadline = NULL
        WHERE dispatch_id = ? AND closed_at IS NULL
      `).run(nextEpoch, dispatchId);
      return { resumed: true, conflict: false, attemptEpoch: nextEpoch, execution: mapExecutionRow(execByDispatch.get(dispatchId)) };
    });
  }

  /** @param {{ botId?: string | null, expiredBefore?: number | null, limit?: number, eligible?: (execution: any) => boolean }} [filters] */
  function listParkedExecutions({ botId = null, expiredBefore = null, limit = 100, eligible } = {}) {
    const { whereSql, params } = buildWhere([
      ["state = 'parked'", true],
      ['bot_id = ?', botId ? String(botId) : null],
      ['parked_deadline IS NOT NULL AND parked_deadline <= ?', Number.isFinite(expiredBefore) ? Number(expiredBefore) : null],
    ]);
    const rows = db.prepare(`SELECT * FROM bot_executions ${whereSql} ORDER BY parked_deadline ASC, created_at ASC`);
    const max = clampLimit(limit, 100);
    const result = [];
    for (const row of rows.iterate(...params)) {
      const execution = mapExecutionRow(row);
      if (eligible && !eligible(execution)) continue;
      result.push(execution);
      if (result.length >= max) break;
    }
    return result;
  }

  /** @param {{ botId?: string | null, activeOnly?: boolean, includeParked?: boolean, limit?: number }} [filters] */
  function listExecutions({ botId = null, activeOnly = false, includeParked = false, limit = 100 } = {}) {
    const activeClause = includeParked
      ? "state IN ('queued','preparing','running','verifying','parked')"
      : "state IN ('queued','preparing','running','verifying')";
    const { whereSql, params } = buildWhere([
      ['bot_id = ?', botId ? String(botId) : null],
      [activeClause, activeOnly ? true : null],
    ]);
    return db.prepare(`SELECT * FROM bot_executions ${whereSql} ORDER BY created_at DESC LIMIT ?`)
      .all(...params, clampLimit(limit, 100)).map(mapExecutionRow);
  }

  return {
    reserveExecutionAtomic,
    transitionExecutionState,
    settleExecutionConditional,
    parkExecutionAtomic,
    resumeParkedExecutionCas,
    getExecutionById: (/** @type {string} */ id) => mapExecutionRow(execById.get(trimStr(id))),
    getExecutionByDispatch: (/** @type {string} */ dispatchId) => mapExecutionRow(execByDispatch.get(trimStr(dispatchId))),
    getExecutionByRequestId: (/** @type {string} */ botId, /** @type {string} */ requestId) => (
      mapExecutionRow(execByBotRequest.get(trimStr(botId), trimStr(requestId)))
    ),
    listParkedExecutions,
    listExecutions,
    ...createWorktreeTableAccess(db),
    ...createWakeOutboxAccess(db),
  };
}
