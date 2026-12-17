import { releaseDualGateBudget, reserveDualGateBudget, resolveCloudWorker } from './execution-carriers.js';
import { botMetaDir, resolveWorktreePath } from './fs-home.js';

/** @param {any} spec @param {string} specDigest @param {any} bound */
function assertSameSubmission(spec, specDigest, bound) {
  if (bound.specDigest === specDigest) return;
  if (spec.requestId && bound.requestId === spec.requestId) {
    throw Object.assign(new Error(`requestId "${spec.requestId}" already bound to a different execution specDigest`), {
      code: 'request_id_conflict', requestId: spec.requestId, existingDispatchId: bound.dispatchId,
    });
  }
  throw Object.assign(new Error(`dispatchId "${spec.dispatchId}" already bound to a different execution specDigest`), {
    code: 'dispatch_id_conflict', dispatchId: spec.dispatchId,
  });
}

/**
 * Before a dispatch has a durable execution row, a local budget reservation
 * may still be waiting for its Space. Share that decision, not the whole turn:
 * replays must see the original execution even while its worker is running.
 * @param {any} runtime @param {number} maxConcurrency
 */
export function createExecutionAdmission(runtime, maxConcurrency) {
  const { workStore, budgetService, dshHome } = runtime;
  /** @type {Map<string, { dispatchId: string, requestId: string | null, specDigest: string, decision: Promise<any> }>} */
  const pending = new Map();

  /** @param {any} requested @param {string} specDigest @param {string | null} safeCwd @param {any} controlBridge */
  async function reserve(requested, specDigest, safeCwd, controlBridge) {
    const spec = requested.machineKind === 'cloud' ? await resolveCloudWorker(requested, controlBridge) : requested;
    const { dispatchId, requestId, botId, machineKind, machineId, machineSize } = spec;
    const isolatedWorktree = machineKind === 'local' && spec.useWorktree;
    const worktreePath = isolatedWorktree ? resolveWorktreePath(botMetaDir(dshHome), dispatchId) : null;
    const branchName = isolatedWorktree ? (spec.branchName || `bot/${dispatchId}`) : null;
    const budget = await reserveDualGateBudget({ budgetService, controlBridge, spec });
    const rollback = (/** @type {string} */ reason) => releaseDualGateBudget({
      budgetService, controlBridge, spec, reservationId: budget.reservationId, reason,
    });
    let reserved;
    try {
      reserved = workStore.reserveExecutionAtomic({
        dispatchId, requestId, botId, parentSessionId: spec.parentSessionId, itemUid: spec.itemUid,
        specDigest, spec, cwd: worktreePath || safeCwd, originalCwd: safeCwd,
        isolatedWorktree, worktreePath, branchName, machineKind, machineId, machineSize,
        intoMode: spec.into, budgetReservationId: budget.reservationId, maxConcurrency,
      });
    } catch (err) {
      if (budget.reserved && !budget.idempotent) await rollback('reserve_execution_failed');
      throw err;
    }
    if (reserved.idempotent && reserved.execution.dispatchId !== dispatchId && budget.reserved && !budget.idempotent) {
      await rollback('idempotent_replay');
    }
    return { ...reserved, spec };
  }

  /** @param {any} spec @param {string} specDigest @param {string | null} safeCwd @param {any} controlBridge */
  return async function admit(spec, specDigest, safeCwd, controlBridge) {
    const { botId, requestId, dispatchId } = spec;
    const existing = (requestId && workStore.getExecutionByRequestId?.(botId, requestId))
      ?? workStore.getExecutionByDispatch?.(dispatchId);
    if (existing) {
      assertSameSubmission(spec, specDigest, existing);
      return { idempotent: true, execution: existing, work: workStore.getWorkByDispatch?.(existing.dispatchId) ?? null };
    }

    const requestKey = requestId ? JSON.stringify([botId, requestId]) : null;
    const dispatchKey = 'dispatch:' + dispatchId;
    const current = (requestKey && pending.get(requestKey)) ?? pending.get(dispatchKey);
    if (current) {
      assertSameSubmission(spec, specDigest, current);
      return { ...await current.decision, idempotent: true };
    }
    const decision = Promise.resolve().then(() => reserve(spec, specDigest, safeCwd, controlBridge));
    const entry = { dispatchId, requestId, specDigest, decision };
    pending.set(dispatchKey, entry);
    if (requestKey) pending.set(requestKey, entry);
    try { return await decision; }
    finally {
      pending.delete(dispatchKey);
      if (requestKey) pending.delete(requestKey);
    }
  };
}
