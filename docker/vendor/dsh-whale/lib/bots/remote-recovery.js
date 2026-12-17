import { matchesDispatch, readRemoteStatus, remoteCommand } from './remote-observer.js';
import { parkExecution, resumeParkedExecution } from './execution-parking.js';
import { ACTIVE_EXECUTION_STATES } from './work-store-executions.js';

/** A client reconnection follows the existing dispatch. Only a runner-owned
 * checkpoint authorizes a new attempt. No retry ever replays the prompt.
 * @param {any} deps
 */
export function createRemoteRecovery(deps) {
  const { runtime, bridge, attach, inFlight, observers, signal, onError } = deps;
  const { workStore, botsStore, eventBus } = runtime;
  /** @type {Map<string, ReturnType<typeof setTimeout>>} */
  const timers = new Map();
  const checking = new Set();

  /** @param {string} dispatchId */
  function unschedule(dispatchId) {
    clearTimeout(timers.get(dispatchId));
    timers.delete(dispatchId);
  }

  /** @param {string} dispatchId @param {number} [retryMs] */
  function schedule(dispatchId, retryMs = 3000) {
    if (signal.aborted || deps.autoReconnect === false || timers.has(dispatchId)) return;
    const timer = setTimeout(() => {
      timers.delete(dispatchId);
      reconnect(dispatchId, { retryMs }).catch(error => onError?.('remote_reconnect', error, { dispatchId }));
    }, retryMs);
    timer.unref?.();
    timers.set(dispatchId, timer);
  }

  /** @param {any} row @param {any} status @param {boolean} [wait] */
  async function follow(row, status, wait = false) {
    const { dispatchId, botId, spec } = row;
    const bot = botsStore.getBot(botId);
    if (!bot || signal.aborted) return { ok: false, code: 'worker_owner_unavailable' };
    inFlight.add(dispatchId);
    const result = await attach({
      bot, spec, specDigest: row.specDigest, executionId: row.executionId, attemptEpoch: row.attemptEpoch,
      work: workStore.getWorkByDispatch(dispatchId), safeCwd: row.originalCwd, controlBridge: bridge(),
      admissionTaskId: 'bot-exec:' + dispatchId, reservationId: row.budgetReservationId,
      initial: status, sessionId: row.workerSessionId, awaitCompletion: wait,
    });
    if (result.completed && !result.passed) {
      return { ...result, ok: false, error: result.receipt?.error || result.state };
    }
    return result;
  }

  /** @param {any} row @param {any} status @param {() => void} retry */
  function restoreObserver(row, status, retry) {
    if (signal.aborted) return status;
    if (status.ok && status.state !== 'parked') return follow(row, status);
    const result = parkExecution({
      workStore, eventBus, dispatchId: row.dispatchId, attemptEpoch: row.attemptEpoch, expectedState: [row.state],
      checkpoint: status.checkpoint, parkedReason: status.ok ? 'runner_paused' : status.code, deadlineMs: row.spec.parkDeadlineMs,
    });
    if (result.parked) retry();
    return { ok: status.ok && result.parked, resumed: false, parked: result.parked, code: status.code };
  }

  /** @param {string} dispatchId @param {any} [options] */
  async function reconnect(dispatchId, options = {}) {
    if (signal.aborted || inFlight.has(dispatchId) || checking.has(dispatchId)) {
      return { ok: false, resumed: false, code: 'observer_active' };
    }
    const row = workStore.getExecutionByDispatch(dispatchId);
    if (!row || row.machineKind === 'local' || (!ACTIVE_EXECUTION_STATES.includes(row.state) && row.state !== 'parked')) {
      return { ok: false, resumed: false, code: 'not_parked' };
    }
    checking.add(dispatchId);
    unschedule(dispatchId);
    const retry = () => schedule(dispatchId, Math.min(60000, (options.retryMs ?? 1500) * 2));
    try {
      const controlBridge = bridge(options.controlBridge);
      const read = () => readRemoteStatus(row.spec, controlBridge, row.workerSessionId, signal);
      if (row.state !== 'parked') return restoreObserver(row, await read(), retry);
      /** @type {any} */
      let status;
      const result = await resumeParkedExecution({
        ...options, dispatchId, workStore, eventBus, controlBridge, budgetService: runtime.budgetService,
        itemsStore: runtime.itemsStore, nextState: 'preparing',
        prepareResume: async () => {
          status = await read();
          if (!status.ok) return status;
          return status.state === 'parked'
            ? { ok: true, paused: true, checkpoint: status.checkpoint }
            : { ok: true, reattach: true };
        },
        onResume: async (/** @type {any} */ execution) => {
          const receipt = status.state !== 'parked' ? status : await remoteCommand(row.spec, controlBridge, 'resume', status.checkpoint, signal);
          if (!receipt?.ok || !matchesDispatch(receipt, row.spec, status.sessionId) || receipt.state === 'parked') {
            return { ok: false, error: receipt?.error || 'resume_unconfirmed' };
          }
          return follow(execution, receipt);
        },
      });
      if (!result.expired && (status?.ok === false || result.code === 'checkpoint_required'
        || (result.code === 'resume_failed' && result.execution?.state === 'parked'))) retry();
      return result;
    } catch (error) {
      if (!signal.aborted) retry();
      throw error;
    } finally {
      checking.delete(dispatchId);
    }
  }

  /** @param {any} row */
  async function stop(row) {
    const { dispatchId, botId, spec } = row;
    const ack = await remoteCommand(spec, bridge(), 'stop', undefined, signal);
    if (!ack?.ok || !matchesDispatch(ack, spec, row.workerSessionId)) {
      return { ok: false, stopped: false, code: ack?.code || 'stop_unconfirmed', error: ack?.error };
    }
    if (!['stopping', 'stopped', 'canceled'].includes(ack.state)) return { ok: false, stopped: false, code: 'not_stopped' };
    if (signal.aborted) return { ok: false, stopped: false, code: 'closed' };
    if (row.state === 'parked') await reconnect(dispatchId);
    const observing = observers.get(dispatchId);
    if (observing) await observing;
    else if (ACTIVE_EXECUTION_STATES.includes(workStore.getExecutionByDispatch(dispatchId)?.state)) await follow(row, ack, true);
    if (signal.aborted) return { ok: false, stopped: false, code: 'closed' };
    const current = workStore.getExecutionByDispatch(dispatchId);
    const stopped = ['stopped', 'canceled'].includes(current.state);
    return { ok: stopped, stopped, botId, dispatchId, work: workStore.getWorkByDispatch(dispatchId) };
  }

  signal.addEventListener('abort', () => { for (const id of timers.keys()) unschedule(id); }, { once: true });
  return { reconnect, schedule, stop };
}
