/**
 * Bridge adapter connecting Whale Bots `bot_work_start` to `dsh-acp`'s
 * `delegationRunner.delegate` without double worktree creation (`isolation: "shared"`).
 */

import { readCordisService } from './cordis-service.js';

export const ACP_DELEGATION_BRIDGE_SYMBOL = Symbol.for('whaleisle.dsh-acp.delegation-bridge');

const NATIVE_WORKER_ALIASES = new Set(['', 'native', 'wisle-core', 'deepseek-harness']);

/** @param {any} runtime @param {any} [options] */
export function resolveAcpBridge(runtime, options = {}) {
  const candidate = options?.acpBridge
    ?? runtime?.acpBridge
    ?? readCordisService(runtime?.ctx, 'acpDelegationBridge')
    ?? /** @type {Record<symbol, any>} */ (globalThis)[ACP_DELEGATION_BRIDGE_SYMBOL]
    ?? null;
  if (!candidate || typeof candidate !== 'object') return null;
  if (typeof candidate.delegate !== 'function' || typeof candidate.listDelegationAgents !== 'function') {
    return null;
  }
  return candidate;
}

/** @param {any} item */
function normalizeAcpWorkerEntry(item) {
  const models = Array.isArray(item.models)
    ? item.models
      .filter((/** @type {any} */ m) => m && typeof m.id === 'string' && m.id.trim())
      .map((/** @type {any} */ m) => ({ id: m.id.trim(), name: String(m.name || m.id).trim() }))
    : [];
  const defaultModel = typeof item.defaultModel === 'string' && item.defaultModel.trim()
    ? item.defaultModel.trim()
    : (models[0]?.id || 'default');
  return {
    id: item.id.trim(),
    name: String(item.name || item.id).trim(),
    runtime: /** @type {'acp'} */ ('acp'),
    defaultModel,
    models,
  };
}

/**
 * List enabled ACP coding agents marked `allowAsSubagent` for Bot Settings and worker resolution.
 * Returns `[]` safely when `dsh-acp` is disabled or unavailable.
 * @param {any} runtime
 * @param {any} [options]
 * @returns {Array<{ id: string, name: string, runtime: 'acp', defaultModel: string, models: Array<{ id: string, name: string }> }>}
 */
export function listAcpCodingWorkers(runtime, options = {}) {
  const bridge = resolveAcpBridge(runtime, options);
  if (!bridge) return [];
  try {
    const raw = bridge.listDelegationAgents();
    if (!Array.isArray(raw)) return [];
    return raw
      .filter((/** @type {any} */ item) => item && typeof item.id === 'string' && item.id.trim())
      .map(normalizeAcpWorkerEntry);
  } catch {
    return [];
  }
}

/** @param {any} bridge @param {string} requestedRaw */
function describeUnavailableAcpAgent(bridge, requestedRaw) {
  const rawAgent = typeof bridge.getAgentById === 'function' ? bridge.getAgentById(requestedRaw) : null;
  if (rawAgent?.enabled && rawAgent.allowAsSubagent !== true) {
    return `ACP coding worker "${requestedRaw}" is not allowed as a subagent (allowAsSubagent is disabled). Enable "Allow as subagent" in ACP settings.`;
  }
  if (rawAgent && !rawAgent.enabled) {
    return `ACP coding worker "${requestedRaw}" is currently disabled in dsh-acp settings.`;
  }
  return `ACP coding worker "${requestedRaw}" is not configured, disabled, or lacks allowAsSubagent.`;
}

/** @param {any} matched @param {any} caller @param {any} args */
function resolveAcpWorkerModel(matched, caller, args) {
  const explicitModel = typeof args?.workerModel === 'string' ? args.workerModel.trim() : '';
  const botDefaultModel = typeof caller?.bot?.defaultWorkerModel === 'string'
    ? caller.bot.defaultWorkerModel.trim()
    : '';
  const model = explicitModel || botDefaultModel || matched.defaultModel || 'default';
  if (explicitModel && matched.models.length > 0 && !matched.models.some((/** @type {any} */ m) => m.id === explicitModel)) {
    const available = matched.models.map((/** @type {any} */ m) => m.id).join(', ');
    return { ok: false, error: `Unknown workerModel "${explicitModel}" for ACP agent "${matched.name}". Available models: ${available}.` };
  }
  return { ok: true, model };
}

/**
 * Resolve the requested coding worker target from explicit `args.workerAgent` or
 * the bot's persisted `defaultWorkerAgent`.
 * Fails fast with a clear error when `dsh-acp` is disabled or the chosen ACP agent
 * lacks `allowAsSubagent`.
 *
 * @param {any} runtime
 * @param {any} caller
 * @param {any} args
 * @param {any} [options]
 * @returns {
 *   | { ok: true, kind: 'native', agentId: null, agentName: string, model: string | null }
 *   | { ok: true, kind: 'acp', agentId: string, agentName: string, model: string, bridge: any }
 *   | { ok: false, error: string }
 * }
 */
export function resolveWorkerTarget(runtime, caller, args, options = {}) {
  const explicitAgent = typeof args?.workerAgent === 'string' ? args.workerAgent.trim() : '';
  const botDefaultAgent = typeof caller?.bot?.defaultWorkerAgent === 'string'
    ? caller.bot.defaultWorkerAgent.trim()
    : '';
  const requestedRaw = explicitAgent || botDefaultAgent;
  if (NATIVE_WORKER_ALIASES.has(requestedRaw.toLowerCase())) {
    return { ok: true, kind: 'native', agentId: null, agentName: 'Wisle Core', model: null };
  }

  const bridge = resolveAcpBridge(runtime, options);
  if (!bridge) {
    return {
      ok: false,
      error: `ACP coding worker "${requestedRaw}" is unavailable because dsh-acp is disabled or not loaded.`,
    };
  }

  const matched = listAcpCodingWorkers(runtime, options).find((item) => item.id === requestedRaw);
  if (!matched) {
    return { ok: false, error: describeUnavailableAcpAgent(bridge, requestedRaw) };
  }

  const modelRes = resolveAcpWorkerModel(matched, caller, args);
  if (!modelRes.ok) return { ok: false, error: modelRes.error || 'Invalid workerModel.' };

  return {
    ok: true,
    kind: 'acp',
    agentId: matched.id,
    agentName: matched.name,
    model: modelRes.model || 'default',
    bridge,
  };
}

/** @param {any} output */
function extractOutputText(output) {
  if (typeof output === 'string') return output;
  if (!Array.isArray(output)) return '';
  return output
    .map((block) => (block && typeof block.text === 'string' ? block.text : ''))
    .filter(Boolean)
    .join('\n')
    .trim();
}

const FAILED_STOP_REASONS = new Set(['error', 'failed', 'aborted', 'cancelled']);

/** @param {any} runtime @param {any} caller @param {string} effectiveCwd @param {any} exec */
function buildAcpParentAgent(runtime, caller, effectiveCwd, exec) {
  return exec?.agent
    ?? readCordisService(runtime?.ctx, 'agents')?.get?.(caller.sessionId)
    ?? {
      id: caller.sessionId,
      session: {
        id: caller.sessionId,
        header: { cwd: effectiveCwd },
        snapshotEvents: () => [],
      },
    };
}

/** @param {any} settled @param {any} receipt */
function normalizeSettledTurn(settled, receipt) {
  const stopReason = settled?.stopReason ?? settled?.status ?? 'completed';
  const ok = settled?.ok !== false && !FAILED_STOP_REASONS.has(stopReason);
  const reply = extractOutputText(settled?.output) || String(settled?.reply ?? '').trim();
  const error = ok ? undefined : String(settled?.diagnostic || settled?.error || `acp_worker_${stopReason}`);
  return {
    ok,
    reply,
    ...(error ? { error } : {}),
    taskId: receipt.taskId ?? null,
    childId: receipt.childId ?? null,
  };
}

/** @param {any} snap @param {any} receipt */
function normalizeWaitSnapshot(snap, receipt) {
  const ok = snap?.status === 'completed';
  const reply = extractOutputText(snap?.output);
  const error = ok ? undefined : String(snap?.diagnostic || `acp_worker_${snap?.status || 'failed'}`);
  return {
    ok,
    reply,
    ...(error ? { error } : {}),
    taskId: receipt.taskId,
    childId: receipt.childId ?? null,
  };
}

/** @param {any} params */
function buildAcpDelegateArgs({ target, workerPrompt, effectiveCwd, args, caller, dispatchId }) {
  return {
    agent: target.agentId,
    ...(target.model && target.model !== 'default' ? { model: target.model } : {}),
    prompt: workerPrompt,
    cwd: effectiveCwd,
    isolation: 'shared',
    description: args?.title || `Whale Bot 工作单元（${caller.bot.name}）`,
    client_request_id: dispatchId,
  };
}

/** @param {any} receipt */
function normalizeImmediateReceipt(receipt) {
  return {
    ok: true,
    reply: extractOutputText(receipt?.output) || String(receipt?.reply ?? '').trim(),
    taskId: receipt?.taskId ?? null,
    childId: receipt?.childId ?? null,
  };
}

/**
 * Execute a single coding worker turn through `dsh-acp`'s `delegationRunner.delegate`
 * inside the pre-created Whale Bots worktree directory using `isolation: "shared"`.
 *
 * @param {{
 *   runtime: any,
 *   caller: any,
 *   target: { agentId: string, agentName: string, model: string, bridge: any },
 *   effectiveCwd: string,
 *   workerPrompt: string,
 *   dispatchId: string,
 *   args: any,
 *   exec?: any,
 * }} params
 */
export async function runAcpWorkerTurn({
  runtime,
  caller,
  target,
  effectiveCwd,
  workerPrompt,
  dispatchId,
  args,
  exec,
}) {
  const parentAgent = buildAcpParentAgent(runtime, caller, effectiveCwd, exec);
  const subagents = readCordisService(runtime?.ctx, 'subagents') ?? runtime?.subagents;
  const delegateArgs = buildAcpDelegateArgs({ target, workerPrompt, effectiveCwd, args, caller, dispatchId });
  const signal = exec?.signal ?? new AbortController().signal;
  const receipt = await target.bridge.delegate(delegateArgs, parentAgent, signal, subagents);

  if (typeof receipt?.result?.then === 'function') {
    return normalizeSettledTurn(await receipt.result, receipt);
  }
  if (typeof target.bridge.waitTask === 'function' && receipt?.taskId) {
    return normalizeWaitSnapshot(await target.bridge.waitTask(parentAgent, receipt.taskId, 20_000, signal), receipt);
  }
  return normalizeImmediateReceipt(receipt);
}
