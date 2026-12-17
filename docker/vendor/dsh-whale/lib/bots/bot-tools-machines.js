/** Authorized machine discovery and workspace moves for Whale Bots. */
import {
  NON_OWNER_IM_REFUSAL_TEXT,
  TAINTED_SESSION_REFUSAL_TEXT,
  UNATTENDED_REFUSAL_TEXT,
  isNonOwnerImTurn,
  isSessionTainted,
  isUnattendedPulseTurn,
} from '../call-origin.js';
import { CONFIRM_TOOL_TIMEOUT_MS } from '../desktop-confirm.js';
import {
  MACHINE_KINDS,
  createCloudControlBridgeClient,
} from './execution-carriers.js';

export const PUBLIC_MACHINE_FIELDS = Object.freeze([
  'machineRef',
  'kind',
  'online',
  'label',
  'capabilities',
  'sizes',
]);

const VALID_KIND_SET = new Set(MACHINE_KINDS);

/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });
/** @param {unknown} v */
const optStr = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);

/** @param {any} raw */
function toOptionalStringSet(raw) {
  return Array.isArray(raw) ? new Set(raw.map(String)) : null;
}

/** @param {any} runtime @param {any} caller @param {any} exec */
function resolveTrustedSpaceId(runtime, caller, exec) {
  return optStr(runtime?.spaceId)
    || optStr(caller?.bot?.spaceId)
    || optStr(runtime?.ctx?.get?.('cloudSpaceId'))
    || optStr(exec?.trustedContext?.spaceId)
    || null;
}

/** @param {any} runtime @param {any} caller @param {any} exec @param {string} key @param {string} fnName */
function resolveCallerAllowedSet(runtime, caller, exec, key, fnName) {
  const fromBot = caller?.bot?.[key];
  if (Array.isArray(fromBot)) return toOptionalStringSet(fromBot);
  const fromRt = runtime?.[fnName]?.(caller?.bot?.id);
  if (Array.isArray(fromRt)) return toOptionalStringSet(fromRt);
  return toOptionalStringSet(exec?.trustedContext?.[key]);
}

/**
 * Derive caller identity and Space strictly from host-trusted runtime/caller context
 * (never from model-supplied tool arguments).
 * @param {any} runtime
 * @param {any} caller
 * @param {any} exec
 */
export function resolveTrustedMachineCaller(runtime, caller, exec) {
  const botId = optStr(caller?.bot?.id) || '';
  return {
    botId,
    spaceId: resolveTrustedSpaceId(runtime, caller, exec),
    principalKind: caller?.kind === 'worker' ? 'worker' : 'owner',
    allowedMachineRefs: resolveCallerAllowedSet(runtime, caller, exec, 'allowedMachineRefs', 'getAllowedMachineRefs'),
    allowedMachineKinds: resolveCallerAllowedSet(runtime, caller, exec, 'allowedMachineKinds', 'getAllowedMachineKinds'),
  };
}

/**
 * Strictly project a single machine entry through the public field allowlist.
 * Never retains `rawItems`, `.seal`, credentials, IPs, SSH host/user, or host paths.
 * @param {any} raw
 */
export function projectPublicMachine(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const machineRef = optStr(raw.machineRef) || optStr(raw.id);
  const kind = optStr(raw.kind);
  if (!machineRef || !kind || !VALID_KIND_SET.has(kind)) return null;

  const online = Boolean(raw.online);
  const label = (optStr(raw.label) || optStr(raw.name) || machineRef).slice(0, 80);
  const capabilities = Array.isArray(raw.capabilities)
    ? [...new Set(raw.capabilities.filter((/** @type {unknown} */ c) => typeof c === 'string' && c.trim()).map((/** @type {string} */ c) => c.trim().slice(0, 48)))]
    : [];

  /** @type {Record<string, any>} */
  const projected = {
    machineRef,
    kind,
    online,
    label,
    capabilities,
  };

  if (kind === 'cloud' && Array.isArray(raw.sizes)) {
    const cleanSizes = raw.sizes
      .map((/** @type {any} */ s) => (typeof s === 'string' ? s.trim() : optStr(s?.id) || optStr(s?.name)))
      .filter((/** @type {string | null} */ s) => Boolean(s))
      .map((/** @type {string} */ s) => s.slice(0, 48));
    if (cleanSizes.length > 0) projected.sizes = [...new Set(cleanSizes)];
  }
  return Object.freeze(projected);
}

/** @param {any} item @param {ReturnType<typeof resolveTrustedMachineCaller>} scope */
function matchesMachineScopeRestrictions(item, scope) {
  const itemSpace = optStr(item.spaceId);
  if (itemSpace && (!scope.spaceId || itemSpace !== scope.spaceId)) return false;
  if (Array.isArray(item.allowedBotIds) && scope.botId && !item.allowedBotIds.includes(scope.botId)) return false;
  return true;
}

/** @param {any} item @param {ReturnType<typeof resolveTrustedMachineCaller>} scope */
function isMachineAuthorizedForCaller(item, scope) {
  if (!item || typeof item !== 'object') return false;
  if (item.authorized === false || item.revoked === true || item.tombstoned === true) return false;
  const kind = optStr(item.kind);
  const ref = optStr(item.machineRef) || optStr(item.id);
  if (!kind || !VALID_KIND_SET.has(kind) || !ref) return false;
  if (scope.allowedMachineRefs && !scope.allowedMachineRefs.has(ref)) return false;
  if (scope.allowedMachineKinds && !scope.allowedMachineKinds.has(kind)) return false;
  return matchesMachineScopeRestrictions(item, scope);
}

/**
 * Filter raw machine candidates by caller authorization scope FIRST, then compute
 * `totalAuthorized`, then apply `includeOffline` and strict public allowlist projection.
 * Preserves host-reported `totalAuthorized` when `includeOffline === false` AND every
 * host-returned item passed local authorization checks (so offline authorized counts
 * already counted by the host are never truncated).
 * @param {any[]} rawCandidates
 * @param {ReturnType<typeof resolveTrustedMachineCaller>} scope
 * @param {{ includeOffline?: boolean, hostTotalAuthorized?: unknown }} [opts]
 */
export function filterAndProjectMachines(rawCandidates, scope, opts = {}) {
  const list = Array.isArray(rawCandidates) ? rawCandidates : [];
  const includeOffline = opts.includeOffline === true;
  const authorized = list.filter((item) => isMachineAuthorizedForCaller(item, scope));
  const removedByLocalAuth = list.length - authorized.length;
  const hostTotal = typeof opts.hostTotalAuthorized === 'number' && Number.isInteger(opts.hostTotalAuthorized)
    ? opts.hostTotalAuthorized
    : null;
  const totalAuthorized = !includeOffline && removedByLocalAuth === 0 && hostTotal !== null && hostTotal >= authorized.length
    ? hostTotal
    : authorized.length;
  const visible = includeOffline ? authorized : authorized.filter((item) => Boolean(item.online));
  const machines = visible
    .map((item) => projectPublicMachine(item))
    .filter((item) => item !== null);
  return { machines, totalAuthorized };
}

/** @param {any} exec */
function checkSensitiveTurnRefusal(exec) {
  if (isNonOwnerImTurn(exec)) {
    return errOut(JSON.stringify({ ok: false, code: 'BOT_NON_OWNER_IM_BLOCKED', error: NON_OWNER_IM_REFUSAL_TEXT }));
  }
  if (isSessionTainted(exec?.agent ?? exec?.session)) {
    return errOut(JSON.stringify({ ok: false, code: 'BOT_SESSION_TAINTED_BLOCKED', error: TAINTED_SESSION_REFUSAL_TEXT }));
  }
  return null;
}

/** @param {any} runtime @param {any} options */
export function resolveControlBridge(runtime, options) {
  return options?.controlBridge ?? runtime?.controlBridge ?? createCloudControlBridgeClient();
}

/** @param {any} bridge @param {ReturnType<typeof resolveTrustedMachineCaller>} scope @param {AbortSignal} [signal] @param {boolean} [includeOffline] */
export async function queryAuthorizedMachines(bridge, scope, signal, includeOffline = false) {
  const res = await bridge.cloudMachines({
    caller: {
      botId: scope.botId,
      ...(scope.spaceId ? { spaceId: scope.spaceId } : {}),
      principalKind: scope.principalKind,
    },
    includeOffline,
  }, signal);

  if (!res || res.ok === false) {
    return {
      ok: /** @type {const} */ (false),
      code: res?.code || 'cloud_machines_unavailable',
      error: res?.error || 'Failed to query authorized machines.',
    };
  }

  const { machines, totalAuthorized } = filterAndProjectMachines(Array.isArray(res) ? res : res.machines, scope, {
    includeOffline,
    hostTotalAuthorized: res.totalAuthorized,
  });
  return { ok: /** @type {const} */ (true), machines, totalAuthorized };
}

/**
 * @param {any} runtime
 * @param {any} caller
 * @param {any} args
 * @param {{ options?: any, exec?: any }} deps
 */
export async function executeBotMachineList(runtime, caller, args, deps = {}) {
  const refused = checkSensitiveTurnRefusal(deps.exec);
  if (refused) return refused;
  const scope = resolveTrustedMachineCaller(runtime, caller, deps.exec);
  if (!scope.botId) return errOut('Caller bot context unavailable.');
  const result = await queryAuthorizedMachines(resolveControlBridge(runtime, deps.options), scope, deps.exec?.signal, args?.includeOffline === true);
  return { ok: result.ok, detail: JSON.stringify(result) };
}

/**
 * A transport acknowledgement alone does not confirm that a move was committed.
 * @param {any} raw
 * @param {string} requestId
 */
function projectWorkspaceMoveResult(raw, requestId) {
  if (raw?.ok !== true || raw.status !== 'committed') {
    return {
      ok: false,
      code: raw?.code || 'workspace_move_failed',
      error: raw?.error || raw?.reason || '未收到工作区迁移完成回执。',
    };
  }
  return {
    ok: true,
    requestId,
    moveId: optStr(raw.moveId),
    status: raw.status,
    sourceMachineRef: optStr(raw.sourceMachineRef),
    targetMachineRef: optStr(raw.targetMachineRef),
    workspaceRef: optStr(raw.workspaceRef),
    targetWorkspaceRef: optStr(raw.targetWorkspaceRef),
    authEpoch: raw.authEpoch ?? null,
    generation: raw.generation ?? null,
    idempotent: Boolean(raw.idempotent),
  };
}

/** @param {any} runtime @param {any} args @param {any} exec */
function resolveExpectedMoveEpoch(runtime, args, exec) {
  if (args?.expectedAuthEpoch !== undefined && args?.expectedAuthEpoch !== null) return args.expectedAuthEpoch;
  if (typeof runtime?.getAuthEpoch === 'function') return runtime.getAuthEpoch();
  return exec?.trustedContext?.authEpoch;
}

/** @param {unknown} raw @param {string} fieldName */
function parseStrictNonNegativeInt(raw, fieldName) {
  if (raw === undefined || raw === null) return { ok: true, value: undefined };
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 0) {
    return { ok: false, error: `invalid_${fieldName}: ${fieldName} must be a non-negative integer.` };
  }
  return { ok: true, value: raw };
}

/** @param {any} runtime @param {any} args @param {any} exec */
function parseWorkspaceMoveParams(runtime, args, exec) {
  const src = args && typeof args === 'object' ? args : {};
  const requestId = optStr(src.requestId);
  const sourceMachineRef = optStr(src.sourceMachineRef);
  const targetMachineRef = optStr(src.targetMachineRef);
  const workspaceRef = optStr(src.workspaceRef);
  if (!requestId || !sourceMachineRef || !targetMachineRef || !workspaceRef) {
    return { ok: false, error: 'requestId, sourceMachineRef, targetMachineRef, and workspaceRef are required.' };
  }
  const targetWorkspaceRef = optStr(src.targetWorkspaceRef);
  if (sourceMachineRef === targetMachineRef && !targetWorkspaceRef) {
    return { ok: false, error: 'targetMachineRef must differ from sourceMachineRef unless targetWorkspaceRef is specified.' };
  }
  const epochCheck = parseStrictNonNegativeInt(resolveExpectedMoveEpoch(runtime, src, exec), 'expectedAuthEpoch');
  if (!epochCheck.ok) return { ok: false, error: epochCheck.error };
  const genCheck = parseStrictNonNegativeInt(src.expectedSourceGeneration, 'expectedSourceGeneration');
  if (!genCheck.ok) return { ok: false, error: genCheck.error };
  return {
    ok: true,
    data: {
      requestId, sourceMachineRef, targetMachineRef, workspaceRef,
      moveId: optStr(src.moveId), sourcePath: optStr(src.sourcePath), targetWorkspaceRef,
      expectedAuthEpoch: epochCheck.value,
      expectedSourceGeneration: genCheck.value,
    },
  };
}

/** @param {any} caller @param {any} data */
function buildMoveConfirmRequest(caller, data) {
  return {
    tool: 'bot_workspace_move',
    action: 'move',
    effect: 'local',
    scope: data.targetMachineRef,
    summary: `${caller.bot.name} 请求将工作区 ${data.workspaceRef} 从 ${data.sourceMachineRef} 迁移到 ${data.targetMachineRef}`,
    details: [
      `请求 ID：${data.requestId}`,
      `源节点：${data.sourceMachineRef}`,
      `目标节点：${data.targetMachineRef}`,
      `工作区：${data.workspaceRef}`,
      ...(data.expectedAuthEpoch !== undefined ? [`预期认证版本：${data.expectedAuthEpoch}`] : []),
    ].join('\n').slice(0, 600),
  };
}

/** @param {any} data @param {any} scope */
function buildWorkspaceMoveBridgePayload(data, scope) {
  /** @type {Record<string, any>} */
  const payload = {
    requestId: data.requestId,
    sourceMachineRef: data.sourceMachineRef,
    targetMachineRef: data.targetMachineRef,
    workspaceRef: data.workspaceRef,
    caller: { botId: scope.botId, ...(scope.spaceId ? { spaceId: scope.spaceId } : {}), principalKind: scope.principalKind },
  };
  if (data.moveId) payload.moveId = data.moveId;
  if (data.sourcePath) payload.sourcePath = data.sourcePath;
  if (data.targetWorkspaceRef) payload.targetWorkspaceRef = data.targetWorkspaceRef;
  if (data.expectedAuthEpoch !== undefined) payload.expectedAuthEpoch = data.expectedAuthEpoch;
  if (data.expectedSourceGeneration !== undefined) payload.expectedSourceGeneration = data.expectedSourceGeneration;
  return payload;
}

/** @param {any} bridge @param {any} scope @param {string} targetRef @param {AbortSignal} [signal] */
async function checkMoveTarget(bridge, scope, targetRef, signal) {
  if (typeof bridge.cloudMachines === 'function' && typeof bridge.cloudWorkspaceMove === 'function') {
    const available = await queryAuthorizedMachines(bridge, scope, signal);
    if (!available.ok) return errOut(JSON.stringify(available));
    const target = available.machines.find(machine => machine?.machineRef === targetRef);
    if (target?.capabilities.includes('workspace-move')) return null;
  }
  return errOut(JSON.stringify({ ok: false, code: 'MOVE_TARGET_UNAVAILABLE', error: '目标节点当前不支持接收整个工作区。' }));
}

/**
 * Execute `bot_workspace_move` over `/desktop/cloud-workspace-move`, forwarding idempotent
 * `requestId` and expected `authEpoch` after turn-origin, taint, and desktop confirmation checks.
 * @param {any} runtime
 * @param {any} caller
 * @param {any} args
 * @param {{ options?: any, exec?: any, requireConfirm?: (req: any, exec: any) => Promise<any> }} deps
 */
export async function executeBotWorkspaceMove(runtime, caller, args, deps = {}) {
  const refused = checkSensitiveTurnRefusal(deps.exec);
  if (refused) return refused;
  if (isUnattendedPulseTurn(deps.exec)) return errOut(UNATTENDED_REFUSAL_TEXT);

  const scope = resolveTrustedMachineCaller(runtime, caller, deps.exec);
  if (!scope.botId) return errOut('Caller bot context unavailable.');

  const parsed = parseWorkspaceMoveParams(runtime, args, deps.exec);
  if (!parsed.ok) return errOut(parsed.error || 'Invalid workspace move arguments.');
  const data = /** @type {any} */ (parsed).data;

  const bridge = resolveControlBridge(runtime, deps.options);
  const signal = deps.exec?.signal;
  const unavailable = await checkMoveTarget(bridge, scope, data.targetMachineRef, signal);
  if (unavailable) return unavailable;

  if (!deps.requireConfirm) return errOut('无法请求工作区迁移确认。');
  const confirmRefused = await deps.requireConfirm(buildMoveConfirmRequest(caller, data), deps.exec);
  if (confirmRefused) return confirmRefused;

  const res = await bridge.cloudWorkspaceMove(buildWorkspaceMoveBridgePayload(data, scope), signal);
  const result = projectWorkspaceMoveResult(res, data.requestId);
  if (result.ok) runtime.eventBus?.emit({ botIds: [scope.botId], kinds: ['workers', 'bot'] });
  return { ok: result.ok, detail: JSON.stringify(result) };
}

/**
 * Build the multi-machine tool definitions (`bot_machine_list` and `bot_workspace_move`).
 * @param {() => any} getRuntime
 * @param {any} options
 * @param {{ resolveCallerBot: (rt: any, exec: any) => any, requireConfirm: (req: any, exec: any) => Promise<any>, makeTool: Function }} helpers
 */
export function buildMachineTools(getRuntime, options, helpers) {
  const { resolveCallerBot, requireConfirm, makeTool } = helpers;
  return [
    makeTool(
      'bot_machine_list',
      'List authorized execution machines (local, cloud, paired-device, ssh) visible to this bot via strict public projection.',
      {
        includeOffline: { type: 'boolean', description: 'Include offline authorized machines (default false).' },
      },
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const refused = checkSensitiveTurnRefusal(exec);
        if (refused) return refused;
        const runtime = getRuntime();
        const caller = resolveCallerBot(runtime, exec);
        if (!caller) return errOut('Caller bot context unavailable.');
        return executeBotMachineList(runtime, caller, args, { options, exec });
      },
    ),

    makeTool(
      'bot_workspace_move',
      'Move a workspace to an authorized online machine that advertises workspace-move in bot_machine_list.',
      {
        requestId: { type: 'string', description: 'Idempotent migration request identifier.', required: true },
        moveId: { type: 'string', description: 'Optional migration staging identifier.' },
        sourceMachineRef: { type: 'string', description: 'Source machine reference.', required: true },
        targetMachineRef: { type: 'string', description: 'Target machine reference.', required: true },
        workspaceRef: { type: 'string', description: 'Workspace reference to migrate.', required: true },
        sourcePath: { type: 'string', description: 'Optional relative source path within workspace.' },
        targetWorkspaceRef: { type: 'string', description: 'Optional target workspace reference.' },
        expectedAuthEpoch: { type: 'number', description: 'Expected host auth epoch (non-negative integer) for publish CAS fence.' },
        expectedSourceGeneration: { type: 'number', description: 'Expected source workspace generation for CAS fence.' },
      },
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const refused = checkSensitiveTurnRefusal(exec);
        if (refused) return refused;
        const runtime = getRuntime();
        const caller = resolveCallerBot(runtime, exec);
        if (!caller) return errOut('Caller bot context unavailable.');
        return executeBotWorkspaceMove(runtime, caller, args, { options, exec, requireConfirm });
      },
      CONFIRM_TOOL_TIMEOUT_MS,
    ),
  ];
}
