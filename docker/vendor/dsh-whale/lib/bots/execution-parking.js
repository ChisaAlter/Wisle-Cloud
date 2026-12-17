import { ACTIVE_EXECUTION_STATES, PARKED_EXECUTION_STATE } from './work-store-executions.js';

export const DEFAULT_PARK_DEADLINE_MS = 30 * 60_000;
export const PARK_DEADLINE_EXCEEDED_REASON = 'park_deadline_exceeded';

/** A transport failure says nothing about the runner. Older device runners
 * also signal a pause by returning a checkpoint with their offline reply.
 * @param {any} row
 */
export function isConfirmedPause(row) {
  return row.machineKind === 'local' || row.parkedReason === 'runner_paused'
    || (row.machineKind !== 'cloud' && row.parkedCheckpoint != null && row.parkedReason !== 'resume_failed');
}

/** @param {any} verdict @param {string} defaultCode @param {string} defaultReason */
function normalizeCheckResult(verdict, defaultCode, defaultReason) {
  if (verdict === true || verdict === undefined) return { ok: true };
  if (verdict === false) return { ok: false, code: defaultCode, reason: defaultReason };
  if (verdict && typeof verdict === 'object') {
    if (verdict.revoked === true) {
      return { ok: false, code: verdict.code || 'device_revoked', reason: verdict.reason || 'Paired device has been revoked.' };
    }
    if (verdict.tombstoned === true) {
      return { ok: false, code: verdict.code || 'device_tombstoned', reason: verdict.reason || 'Paired device has been tombstoned.' };
    }
    if (verdict.ok === false || verdict.valid === false || verdict.allowed === false) {
      return { ok: false, code: verdict.code || defaultCode, reason: verdict.reason || defaultReason };
    }
    return { ok: true };
  }
  return { ok: false, code: defaultCode, reason: defaultReason };
}

/** @param {any} execution @param {number} now @param {string} reason */
function buildExpiredReceipt(execution, now, reason) {
  return Object.freeze({
    version: 1,
    executionId: execution.executionId,
    dispatchId: execution.dispatchId,
    attempt: execution.attemptEpoch,
    specDigest: execution.specDigest,
    treeDigest: 'parked-expired',
    state: 'failed',
    passed: false,
    exitCode: 1,
    verifyStatus: null,
    verifyExitCode: null,
    worktree: null,
    error: reason,
    expired: true,
    settledAt: now,
  });
}

/** @param {any} params @param {number} now */
function resolveParkDeadline(params, now) {
  if (Number.isFinite(params.deadline)) return Math.trunc(Number(params.deadline));
  const delta = Number.isFinite(params.deadlineMs) && Number(params.deadlineMs) > 0
    ? Math.trunc(Number(params.deadlineMs))
    : DEFAULT_PARK_DEADLINE_MS;
  return now + delta;
}

/** @param {any} workStore @param {any} params */
function resolveParkAttemptEpoch(workStore, params) {
  if (Number.isInteger(params.attemptEpoch)) return Number(params.attemptEpoch);
  const existing = typeof workStore.getExecutionByDispatch === 'function' ? workStore.getExecutionByDispatch(params.dispatchId) : null;
  return existing?.attemptEpoch ?? 1;
}

/** @param {any} params */
export function parkExecution(params) {
  const src = params && typeof params === 'object' ? params : {};
  const { workStore, eventBus = null, dispatchId } = src;
  if (!workStore || typeof workStore.parkExecutionAtomic !== 'function') {
    throw Object.assign(new Error('workStore with parkExecutionAtomic is required'), { code: 'invalid_argument' });
  }
  const now = Number.isFinite(src.now) ? Number(src.now) : Date.now();
  const effectiveDeadline = resolveParkDeadline(src, now);
  const attemptEpoch = resolveParkAttemptEpoch(workStore, src);
  const parkedReason = typeof src.parkedReason === 'string' && src.parkedReason.trim() ? src.parkedReason.trim() : 'node_offline';

  const res = workStore.parkExecutionAtomic({
    dispatchId, attemptEpoch, expectedState: src.expectedState ?? ACTIVE_EXECUTION_STATES,
    parkedReason, checkpoint: src.checkpoint ?? null, parkedDeadline: effectiveDeadline, now,
  });

  if (res.parked && res.execution?.botId && eventBus) {
    eventBus.emit({ botIds: [res.execution.botId], kinds: ['workers', 'items', 'chats'] });
  }
  return {
    ok: res.parked, parked: res.parked, conflict: res.conflict, deadline: effectiveDeadline,
    attemptEpoch: res.execution?.attemptEpoch ?? attemptEpoch, execution: res.execution,
  };
}

/** @param {any} params */
async function cleanupExpiredBudgetAndItem({ workStore, budgetService, itemsStore, eventBus, controlBridge, execution, targetEpoch, reason, receipt, now }) {
  let budgetReleased = false;
  if (typeof budgetService?.releaseDispatchBudget === 'function') {
    budgetReleased = Boolean(budgetService.releaseDispatchBudget({ dispatchId: execution.dispatchId, at: now })?.released);
  } else if (typeof workStore.releaseDispatchBudgetAtomic === 'function') {
    budgetReleased = Boolean(workStore.releaseDispatchBudgetAtomic({ dispatchId: execution.dispatchId }, now)?.released);
  }
  if (execution.machineKind === 'cloud' && typeof controlBridge?.cloudBilling === 'function') {
    await controlBridge.cloudBilling({
      action: 'release', dispatchId: execution.dispatchId,
      reservationId: execution.budgetReservationId ?? undefined, reason,
    }).catch(() => null);
  }
  if (execution.itemUid && typeof itemsStore?.recordWorkerReceipt === 'function') {
    try {
      itemsStore.recordWorkerReceipt(execution.itemUid, {
        dispatchId: execution.dispatchId, executionId: execution.executionId, attemptEpoch: targetEpoch,
        deliverySessionId: execution.parentSessionId, status: 'needs_you', text: `Parked worker \`${execution.dispatchId}\` expired (${reason}).`, receipt,
      });
    } catch { /* Preserve expiration even if linked item was closed concurrently. */ }
  }
  eventBus?.emit?.({ botIds: [execution.botId], kinds: ['workers', 'items', 'chats'] });
  return budgetReleased;
}

/**
 * Atomically settle an expired parked execution as `failed('park_deadline_exceeded')`,
 * releasing worker concurrency quota and any active budget reservation.
 * @param {{
 *   workStore: any,
 *   budgetService?: any,
 *   itemsStore?: any,
 *   eventBus?: any,
 *   controlBridge?: any,
 *   dispatchId: string,
 *   attemptEpoch?: number,
 *   reason?: string,
 *   now?: number,
 * }} params
 */
export async function expireParkedExecution(params) {
  const execution = params.workStore.getExecutionByDispatch(params.dispatchId);
  if (execution?.state !== PARKED_EXECUTION_STATE) {
    return { expired: false, conflict: true, execution, budgetReleased: false };
  }
  if (!isConfirmedPause(execution)) {
    return { expired: false, conflict: false, execution, budgetReleased: false };
  }
  const now = Number.isFinite(params.now) ? Number(params.now) : Date.now();
  return settleExpiry(params, execution, now, params.reason?.trim() || PARK_DEADLINE_EXCEEDED_REASON);
}

/** @param {any} params @param {any} execution @param {number} now @param {string} reason */
async function settleExpiry(params, execution, now, reason) {
  const { workStore, budgetService, itemsStore, eventBus, controlBridge } = params;
  const targetEpoch = params.attemptEpoch ?? execution.attemptEpoch;
  const receipt = buildExpiredReceipt(execution, now, reason);
  const settled = workStore.settleExecutionConditional({
    dispatchId: execution.dispatchId, attemptEpoch: targetEpoch,
    expectedState: [PARKED_EXECUTION_STATE], terminalState: 'failed',
    treeDigest: receipt.treeDigest, receipt, error: reason,
    closeReason: PARK_DEADLINE_EXCEEDED_REASON, itemUid: execution.itemUid ?? null,
    wakePayload: {
      kind: 'worker_settled', executionId: execution.executionId, dispatchId: execution.dispatchId,
      attempt: targetEpoch, state: 'failed', passed: false, reason,
      summary: `Parked worker ${execution.dispatchId} expired (${reason}).`, receipt,
    },
    now,
  });

  const budgetReleased = settled.settled
    ? await cleanupExpiredBudgetAndItem({ workStore, budgetService, itemsStore, eventBus, controlBridge, execution, targetEpoch, reason, receipt, now })
    : false;

  return { expired: settled.settled, conflict: settled.conflict, execution: settled.execution, receipt, budgetReleased };
}

/**
 * Only the remote observer can resolve an unconfirmed dispatch.
 * @param {{ workStore: any, budgetService?: any, itemsStore?: any, eventBus?: any, controlBridge?: any, botId?: string | null, now?: number, limit?: number }} params
 */
export async function reapExpiredParkedExecutions(params) {
  const { workStore, botId = null, limit = 100 } = params ?? {};
  const now = Number.isFinite(params?.now) ? Number(params.now) : Date.now();
  if (!workStore || typeof workStore.listParkedExecutions !== 'function') {
    return { ok: true, expiredCount: 0, expiredDispatchIds: [] };
  }
  const expiredRows = workStore.listParkedExecutions({ botId, expiredBefore: now, limit, eligible: isConfirmedPause });
  /** @type {string[]} */
  const expiredDispatchIds = [];
  for (const row of expiredRows) {
    const res = await expireParkedExecution({ ...params, dispatchId: row.dispatchId, attemptEpoch: row.attemptEpoch, now });
    if (res.expired) expiredDispatchIds.push(row.dispatchId);
  }
  return { ok: true, expiredCount: expiredDispatchIds.length, expiredDispatchIds };
}

/** @param {any} workStore @param {any} execution */
function verifyBudgetReservationActive(workStore, execution) {
  const getResv = workStore.getBudgetReservationByDispatch;
  if (typeof getResv !== 'function') return { ok: true };
  const reservation = getResv(execution.dispatchId);
  if (execution.budgetReservationId) {
    if (!reservation || reservation.reservationId !== execution.budgetReservationId || reservation.status !== 'reserved') {
      return {
        ok: false, code: 'budget_reservation_invalid',
        reason: `Budget reservation "${execution.budgetReservationId}" is no longer active (status=${reservation?.status ?? 'missing'}).`,
      };
    }
    return { ok: true };
  }
  if (reservation && reservation.status !== 'reserved') {
    return {
      ok: false, code: 'budget_reservation_invalid',
      reason: `Budget reservation for "${execution.dispatchId}" is no longer active (status=${reservation.status}).`,
    };
  }
  return { ok: true };
}

/** @param {any} params @param {any} execution */
async function evaluateResumePreconditions(params, execution) {
  if (typeof params.checkDeviceStatus === 'function') {
    const devCheck = normalizeCheckResult(await params.checkDeviceStatus(execution), 'device_revoked', 'Target device is revoked or tombstoned.');
    if (!devCheck.ok) return { ok: false, resumed: false, code: devCheck.code, reason: devCheck.reason, execution };
  }
  if (typeof params.checkAuthorization === 'function') {
    const authCheck = normalizeCheckResult(await params.checkAuthorization(execution), 'authorization_invalid', 'Authorization or Space binding is no longer valid.');
    if (!authCheck.ok) return { ok: false, resumed: false, code: authCheck.code, reason: authCheck.reason, execution };
  }
  if (params.expectedAttemptEpoch !== undefined && Number(params.expectedAttemptEpoch) !== execution.attemptEpoch) {
    return {
      ok: false, resumed: false, code: 'attempt_epoch_mismatch',
      reason: `Stale attemptEpoch ${params.expectedAttemptEpoch}; current DB attemptEpoch is ${execution.attemptEpoch}.`,
      currentAttemptEpoch: execution.attemptEpoch, execution,
    };
  }
  const budgetCheck = verifyBudgetReservationActive(params.workStore, execution);
  if (!budgetCheck.ok) return { ok: false, resumed: false, code: budgetCheck.code, reason: budgetCheck.reason, execution };
  return null;
}

/**
 * @typedef {{
 *   workStore: any,
 *   budgetService?: any,
 *   itemsStore?: any,
 *   eventBus?: any,
 *   controlBridge?: any,
 *   dispatchId: string,
 *   expectedAttemptEpoch?: number,
 *   nextState?: string,
 *   now?: number,
 *   checkDeviceStatus?: (execution: any) => Promise<any> | any,
 *   checkAuthorization?: (execution: any) => Promise<any> | any,
 *   prepareResume?: (execution: any) => Promise<any>,
 *   onResume?: (execution: any, meta: { previousAttemptEpoch: number, attemptEpoch: number, checkpoint: any }) => Promise<any> | any,
 * }} ResumeRequest
 */

/** @param {ResumeRequest} params @param {any} execution @param {number} now */
async function expireResume(params, execution, now, reason = PARK_DEADLINE_EXCEEDED_REASON) {
  const expired = await settleExpiry({ ...params, attemptEpoch: execution.attemptEpoch }, execution, now, reason);
  if (!expired.expired) return resumeConflict(params.dispatchId, expired.execution);
  return {
    ok: false, resumed: false, expired: true, code: reason,
    reason: reason === 'DISPATCH_NOT_FOUND'
      ? `Space did not receive dispatch ${params.dispatchId} before the deadline.`
      : `Paused execution ${params.dispatchId} exceeded its resume deadline.`,
    budgetReleased: expired.budgetReleased, execution: expired.execution,
  };
}

/** @param {string} dispatchId @param {any} execution */
function resumeConflict(dispatchId, execution) {
  return { ok: false, resumed: false, conflict: true, code: 'resume_cas_conflict', reason: `Concurrent state change prevented resuming parked execution "${dispatchId}".`, execution };
}

/** Reading the original result never starts another attempt.
 * @param {ResumeRequest} params @param {any} execution @param {any} plan @param {number} now
 */
function checkResumePlan(params, execution, plan, now) {
  const due = now >= (execution.parkedDeadline ?? Infinity);
  if (plan?.ok === false) {
    if (due && execution.machineKind === 'cloud' && !execution.workerSessionId && plan.code === 'DISPATCH_NOT_FOUND') {
      return expireResume(params, execution, now, plan.code);
    }
    return { ...plan, resumed: false, execution };
  }
  if (plan?.reattach) return null;
  if (due) {
    if (plan?.paused || isConfirmedPause(execution)) return expireResume(params, execution, now);
    return { ok: false, resumed: false, code: 'unconfirmed', execution };
  }
  if (plan?.paused && !plan.checkpoint) return { ok: false, resumed: false, code: 'checkpoint_required', execution };
  return null;
}

/** @param {ResumeRequest} params */
export async function resumeParkedExecution(params) {
  const { workStore, dispatchId, nextState = 'running', onResume } = params;
  const execution = workStore.getExecutionByDispatch(dispatchId);
  if (!execution) {
    return { ok: false, resumed: false, code: 'execution_not_found', reason: `Execution not found: ${dispatchId}`, execution: null };
  }
  if (execution.state !== PARKED_EXECUTION_STATE) {
    return { ok: false, resumed: false, code: 'not_parked', reason: `Execution "${dispatchId}" is in state "${execution.state}" and cannot be resumed from park.`, execution };
  }

  const blocked = await evaluateResumePreconditions(params, execution);
  if (blocked) return blocked;

  const deadline = execution.parkedDeadline ?? Infinity;
  const readTime = () => Number.isFinite(params.now) ? Number(params.now) : Date.now();
  const paused = isConfirmedPause(execution);
  const checkedAt = readTime();
  if (checkedAt >= deadline && paused) return expireResume(params, execution, checkedAt);
  if (typeof onResume !== 'function') {
    return { ok: false, resumed: false, code: 'resume_handler_unavailable', execution };
  }
  const plan = await params.prepareResume?.(execution);
  const now = readTime();
  const refusal = checkResumePlan(params, execution, plan, now);
  if (refusal) return refusal;
  const reattach = plan?.reattach === true;
  const cas = workStore.resumeParkedExecutionCas({ dispatchId, expectedAttemptEpoch: execution.attemptEpoch, nextState, reattach, now });
  if (!cas.resumed) return resumeConflict(dispatchId, cas.execution);
  return deliverResume({ ...params, nextState, onResume }, execution, cas, reattach, now);
}

/** @param {ResumeRequest & { onResume: NonNullable<ResumeRequest['onResume']>, nextState: string }} params
 * @param {any} execution @param {any} cas @param {boolean} reattach @param {number} now
 */
async function deliverResume({ workStore, dispatchId, eventBus, nextState, onResume }, execution, cas, reattach, now) {
  const previousAttemptEpoch = execution.attemptEpoch;
  const savedCheckpoint = execution.parkedCheckpoint;
  eventBus?.emit?.({ botIds: [execution.botId], kinds: ['workers', 'items', 'chats'] });
  let resumeResult;
  try {
    resumeResult = await onResume(cas.execution, { previousAttemptEpoch, attemptEpoch: cas.attemptEpoch, checkpoint: savedCheckpoint });
    if (resumeResult?.completed || resumeResult?.parked) {
      return {
        ok: resumeResult.passed === true, resumed: false, recovered: Boolean(resumeResult.completed),
        execution: workStore.getExecutionByDispatch(dispatchId), resumeResult,
        code: resumeResult.code ?? resumeResult.state,
      };
    }
    if (resumeResult?.ok === false) throw new Error(resumeResult.error || resumeResult.code || 'Resume refused');
  } catch (error) {
    const parked = workStore.parkExecutionAtomic({
      dispatchId, attemptEpoch: cas.attemptEpoch, expectedState: [nextState],
      checkpoint: savedCheckpoint, parkedDeadline: execution.parkedDeadline, parkedReason: 'resume_failed', now,
    });
    eventBus?.emit?.({ botIds: [execution.botId], kinds: ['workers', 'items', 'chats'] });
    return { ok: false, resumed: false, code: 'resume_failed', execution: parked.execution, reason: String(error) };
  }
  return {
    ok: true, resumed: !reattach, reattached: reattach,
    previousAttemptEpoch, attemptEpoch: cas.attemptEpoch, checkpoint: savedCheckpoint,
    execution: workStore.getExecutionByDispatch(dispatchId), resumeResult,
  };
}
