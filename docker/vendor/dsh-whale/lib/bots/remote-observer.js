import { setTimeout as delay } from 'node:timers/promises';

const WATCHING = new Set(['preparing', 'running', 'stopping']);
const FINISHED = new Set(['completed', 'succeeded', 'failed', 'stopped', 'canceled']);

/** Never replay start to discover the result of an uncertain request.
 * @param {any} spec @param {any} bridge @param {string} action @param {any} [checkpoint] @param {AbortSignal} [signal]
 */
export function remoteCommand(spec, bridge, action, checkpoint, signal) {
  const { machineRef, dispatchId } = spec;
  const requestId = (spec.requestId || dispatchId) + ':' + action;
  if (spec.machineKind === 'cloud') {
    return bridge.cloudSpaceSession({ machineRef, spaceId: spec.spaceId, dispatchId, requestId, action, checkpoint }, signal);
  }
  return bridge.cloudDeviceRpc({
    machineRef, requestId, method: (spec.machineKind === 'ssh' ? 'ssh.' : '') + 'worker.' + action,
    params: { dispatchId, checkpoint },
  }, signal);
}

/** Only typed receipts for this dispatch can advance the local execution.
 * Older synchronous carriers can return a final reply inline, but a bare
 * acknowledgement is neither an execution nor a successful result.
 * @param {any} res @param {any} spec @param {string | null} [sessionId]
 */
export function matchesDispatch(res, spec, sessionId = null) {
  return res?.dispatchId === spec.dispatchId
    && (!sessionId || res.sessionId === sessionId)
    && (res.state === 'preparing' || ['failed', 'stopped', 'canceled'].includes(res.state) || Boolean(res.sessionId))
    && (WATCHING.has(res.state) || FINISHED.has(res.state) || res.state === 'parked');
}

/** @param {any} result */
function received(result) {
  return result?.ok === true && !result.offline;
}

/** A failed poll is not a worker outcome. Only this session can finish the dispatch.
 * @param {any} spec @param {any} bridge @param {string | null} sessionId @param {AbortSignal} [signal]
 */
export async function readRemoteStatus(spec, bridge, sessionId, signal) {
  const result = await remoteCommand(spec, bridge, 'status', undefined, signal);
  if (signal?.aborted) return { ok: false, code: 'closed' };
  if (received(result) && matchesDispatch(result, spec, sessionId)) return result;
  return { ok: false, offline: true, code: result?.ok ? 'receipt_mismatch' : result?.code || 'unconfirmed' };
}

/** @param {any} result */
function inlineReply(result) {
  return result?.ok === true && !result.state && typeof result.reply === 'string';
}

/** @param {any} result */
function interruption(result) {
  if (result.state === 'parked') return { ...result, parked: true, parkedReason: 'runner_paused' };
  if (['failed', 'stopped', 'canceled'].includes(result.state)) {
    return { ...result, ok: false, stopped: result.state !== 'failed', error: result.error || result.state };
  }
  return null;
}

/** @param {any} params @param {() => Promise<any>} start */
export async function observeRemote(params, start) {
  const { spec, controlBridge, signal, onAccepted } = params;
  let result = params.initial ?? await start();
  let sessionId = params.sessionId ?? null;
  let backoffMs = 500;
  let accepted = false;
  if (!params.initial && inlineReply(result)) {
    if (result.dispatchId && result.dispatchId !== spec.dispatchId) return mismatch();
    return result;
  }
  if (received(result) && !matchesDispatch(result, spec, sessionId)) return mismatch();
  while (!signal?.aborted && received(result)) {
    const interrupted = interruption(result);
    if (interrupted) return interrupted;
    if (result.sessionId) sessionId = result.sessionId;
    if (!accepted && result.state !== 'preparing' && result.state !== 'stopping') {
      accepted = true;
      onAccepted?.(result);
    }
    if (!WATCHING.has(result.state)) return result;
    await delay(backoffMs, undefined, { signal });
    backoffMs = Math.min(3000, backoffMs * 2);
    result = await readRemoteStatus(spec, controlBridge, sessionId, signal);
  }
  return result;
}

function mismatch() {
  return { ok: false, code: 'receipt_mismatch', error: 'Worker did not acknowledge this dispatch and session.' };
}
