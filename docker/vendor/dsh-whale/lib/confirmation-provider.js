/**
 * Headless-capable confirmation channel abstraction (`ConfirmationProvider`)
 * for dsh-whale model tools.
 *
 * - Default desktop provider preserves loopback `/desktop/confirm` and
 *   `/desktop/show-secret` semantics 100%, failing closed when unattended or
 *   when the desktop control channel is absent.
 * - Cloud confirmation provider (`createCloudConfirmationProvider`) hands
 *   interactive confirmations off to `Needs You` (`enqueueNeedsYou`) and allows
 *   unattended pulse turns ONLY on verified `standing-grant` allowlist hits
 *   with an audit trail (never bypassing non-owner IM or abort guards).
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import fs from 'node:fs';
import path from 'node:path';
import { internalSecret } from 'dsh-shared/internal-secret';
import { REDACTED_MARKER, REDACTION_FAILURE_TEXT, redactValue } from 'dsh-shared/secret-redactor';
import {
  ABORTED_TEXT,
  NON_OWNER_IM_REFUSAL_TEXT,
  UNATTENDED_REFUSAL_TEXT,
  isNonOwnerImTurn,
  isUnattendedPulseTurn,
} from './call-origin.js';
import { readCordisService } from './bots/cordis-service.js';

export const CONFIRM_TIMEOUT_MS = 240_000;
export const CONFIRM_TOOL_TIMEOUT_MS = 250_000;

export const DECLINED_TEXT = '用户拒绝了这次操作，不要重试，除非用户再次明确要求。';
export const NEEDS_YOU_PENDING_TEXT = '当前操作已转入待处理列表等待审批，在用户明确批准前未执行。';
export { ABORTED_TEXT, NON_OWNER_IM_REFUSAL_TEXT, UNATTENDED_REFUSAL_TEXT };

const PROVIDER_STATE_SYMBOL = Symbol.for('whaleisle.dsh-whale.confirmationProviderState');
const RESET_TO_DEFAULT = Symbol('whaleisle.dsh-whale.confirmationProviderDefault');
const MAX_AUDIT_ENTRIES = 500;
const ACTIVE_GRANT_STATUSES = new Set(['active', 'approved', 'verified']);

/** @returns {{ url: string, token: string } | null} */
export function controlConfig() {
  const url = String(process.env.DSH_DESKTOP_INSTALL_URL ?? '').trim();
  const token = internalSecret('DSH_DESKTOP_INSTALL_TOKEN').trim();
  return url && token ? { url, token } : null;
}

/** @param {AbortSignal | null | undefined} signal */
function buildControlSignal(signal) {
  const timeout = AbortSignal.timeout(CONFIRM_TIMEOUT_MS);
  if (!signal) return timeout;
  return AbortSignal.any([timeout, signal]);
}

/**
 * @param {{ url: string, token: string }} control
 * @param {string} pathname
 * @param {any} body
 * @param {AbortSignal | null | undefined} signal
 * @param {typeof fetch} [fetchImpl]
 */
async function postControl(control, pathname, body, signal, fetchImpl = fetch) {
  if (signal?.aborted) return { ok: false, aborted: true };
  let response;
  try {
    response = await fetchImpl(`${control.url}${pathname}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${control.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
      // The dialog waits on a human, so this matches the install timeout,
      // while aborting immediately when the caller's tool execution cancels.
      signal: buildControlSignal(signal),
    });
  } catch {
    return signal?.aborted ? { ok: false, aborted: true } : { ok: false };
  }
  if (signal?.aborted) return { ok: false, aborted: true };
  try {
    const json = await response.json();
    if (signal?.aborted) return { ok: false, aborted: true };
    return json;
  } catch {
    return { ok: false };
  }
}

/** @param {any} request */
export function normalizeConfirmationRequest(request) {
  return {
    tool: String(request?.tool ?? ''),
    action: String(request?.action ?? ''),
    effect: String(request?.effect ?? ''),
    // Optional scope narrows a run-scoped "always" or standing grant to the
    // exact same target set (e.g. the sorted sensitive keys a config patch writes).
    scope: String(request?.scope ?? ''),
    summary: String(request?.summary ?? ''),
    details: String(request?.details ?? ''),
  };
}

/** @param {any} request */
function normalizeSecretRequest(request) {
  return {
    title: String(request?.title ?? ''),
    label: String(request?.label ?? ''),
    secret: String(request?.secret ?? ''),
    hint: String(request?.hint ?? ''),
  };
}

/**
 * Create the default Electron main-process confirmation provider using
 * `/desktop/confirm` and `/desktop/show-secret`.
 * @param {{ getControlConfig?: () => ({ url: string, token: string } | null), fetchImpl?: typeof fetch }} [options]
 */
export function createDesktopConfirmationProvider({
  getControlConfig = controlConfig,
  fetchImpl = fetch,
} = {}) {
  return Object.freeze({
    kind: 'desktop',
    /**
     * @param {any} request
     * @param {{ signal?: AbortSignal | null, exec?: any, unattended?: boolean }} [context]
     */
    async confirm(request, context = {}) {
      const signal = context.signal;
      if (signal?.aborted) return { ok: false, aborted: true };
      if (isNonOwnerImTurn(context.exec)) {
        return { ok: false, nonOwnerIm: true, error: NON_OWNER_IM_REFUSAL_TEXT };
      }
      if (context.unattended === true || isUnattendedPulseTurn(context.exec)) {
        return { ok: false, unattended: true, error: UNATTENDED_REFUSAL_TEXT };
      }
      const control = getControlConfig();
      if (!control) return { ok: false };
      return postControl(
        control,
        '/desktop/confirm',
        normalizeConfirmationRequest(request),
        signal,
        fetchImpl,
      );
    },
    /**
     * @param {any} request
     * @param {{ signal?: AbortSignal | null }} [context]
     */
    async showSecret(request, context = {}) {
      const signal = context.signal;
      if (signal?.aborted) return { ok: false, aborted: true };
      const control = getControlConfig();
      if (!control) return { ok: false };
      return postControl(
        control,
        '/desktop/show-secret',
        normalizeSecretRequest(request),
        signal,
        fetchImpl,
      );
    },
  });
}

const DEFAULT_DESKTOP_PROVIDER = createDesktopConfirmationProvider();

/** @returns {{ als: AsyncLocalStorage<any>, registered: any, harnessProviders: any[] }} */
function getProviderState() {
  const store = /** @type {Record<symbol, any>} */ (globalThis);
  if (!store[PROVIDER_STATE_SYMBOL]) {
    store[PROVIDER_STATE_SYMBOL] = {
      als: new AsyncLocalStorage(),
      registered: null,
      harnessProviders: [],
    };
  }
  if (!Array.isArray(store[PROVIDER_STATE_SYMBOL].harnessProviders)) {
    store[PROVIDER_STATE_SYMBOL].harnessProviders = [];
  }
  return store[PROVIDER_STATE_SYMBOL];
}

/** @param {any} provider */
function assertValidProvider(provider) {
  if (!provider || typeof provider !== 'object' || typeof provider.confirm !== 'function') {
    throw new TypeError('ConfirmationProvider must be an object implementing confirm(request, context)');
  }
  return provider;
}

/**
 * Register or clear the process-level confirmation provider.
 * Returns a restore function for deterministic teardown.
 * @param {any} provider
 * @returns {() => void}
 */
export function setConfirmationProvider(provider) {
  const state = getProviderState();
  const previous = state.registered;
  const next = provider == null ? null : assertValidProvider(provider);
  state.registered = next;
  return () => {
    if (state.registered === next) {
      state.registered = previous;
    }
  };
}

/**
 * Run `fn` with a scoped confirmation provider via `AsyncLocalStorage`.
 * Passing `null`/`undefined` scopes back to the default desktop provider.
 * @template T
 * @param {any} provider
 * @param {() => T} fn
 * @returns {T}
 */
export function withConfirmationProvider(provider, fn) {
  const state = getProviderState();
  const scoped = provider == null ? RESET_TO_DEFAULT : assertValidProvider(provider);
  return state.als.run(scoped, fn);
}

/**
 * Resolve the currently active confirmation provider:
 * AsyncLocalStorage scope -> explicit `setConfirmationProvider` ->
 * active Harness inline-approval provider -> desktop default.
 */
export function getConfirmationProvider() {
  const state = getProviderState();
  const scoped = state.als.getStore();
  if (scoped === RESET_TO_DEFAULT) return DEFAULT_DESKTOP_PROVIDER;
  if (scoped) return scoped;
  if (state.registered) return state.registered;
  const harnessStack = state.harnessProviders;
  if (Array.isArray(harnessStack) && harnessStack.length > 0) {
    return harnessStack[harnessStack.length - 1];
  }
  return DEFAULT_DESKTOP_PROVIDER;
}

/** @param {any} candidate @param {string} actual */
function matchesExactField(candidate, actual) {
  if (candidate === undefined || candidate === null) return true;
  if (Array.isArray(candidate)) {
    return candidate.some((entry) => typeof entry === 'string' && entry !== '*' && entry === actual);
  }
  return typeof candidate === 'string' && candidate !== '*' && candidate === actual;
}

/** @param {any} grant @param {number} nowMs */
function isGrantActiveAt(grant, nowMs) {
  if (grant.revoked === true || Boolean(grant.revokedAt)) return false;
  if (grant.status !== undefined && !ACTIVE_GRANT_STATUSES.has(String(grant.status))) return false;
  if (grant.expiresAt === undefined || grant.expiresAt === null) return true;
  const expMs = typeof grant.expiresAt === 'number'
    ? grant.expiresAt
    : Date.parse(String(grant.expiresAt));
  return Number.isFinite(expMs) && expMs > nowMs;
}

/** @param {any} decision @param {any} grant */
function extractGrantIdentity(decision, grant) {
  const grantId = String(grant.grantId ?? grant.id ?? decision.grantId ?? decision.id ?? '').trim();
  const explicitFalse = decision.verified === false || grant.verified === false;
  const explicitTrue = decision.verified === true || grant.verified === true;
  if (explicitFalse || (!grantId && !explicitTrue)) return null;
  return grantId || 'standing-grant';
}

/** @param {any} grant @param {ReturnType<typeof normalizeConfirmationRequest>} request */
function matchesGrantScope(grant, request) {
  if (!matchesExactField(grant.tools ?? grant.tool, request.tool)) return false;
  if (!matchesExactField(grant.actions ?? grant.action, request.action)) return false;
  if (!matchesExactField(grant.effects ?? grant.effect, request.effect)) return false;
  const scope = grant.scopes ?? grant.scope;
  if (scope !== undefined && scope !== null && (request.scope || scope !== '')) {
    if (!matchesExactField(scope, request.scope)) return false;
  }
  return true;
}

/**
 * Strictly verify a `checkStandingGrant` result against time, revocation,
 * verification flag, and tool/action/effect/scope constraints.
 * @param {any} decision
 * @param {ReturnType<typeof normalizeConfirmationRequest>} request
 * @param {number} [nowMs]
 * @returns {{ allowed: true, grantId: string } | { allowed: false, reason: string }}
 */
export function verifyStandingGrantDecision(decision, request, nowMs = Date.now()) {
  if (!decision || typeof decision !== 'object') return { allowed: false, reason: 'invalid-grant' };
  const grant = decision.grant && typeof decision.grant === 'object' ? decision.grant : decision;
  const allowedFlag = decision.ok === true || decision.allowed === true || decision.matched === true || grant.allowed === true;
  if (!allowedFlag) return { allowed: false, reason: 'not-matched' };
  const grantId = extractGrantIdentity(decision, grant);
  if (!grantId) return { allowed: false, reason: 'unverified' };
  if (decision.revoked === true || !isGrantActiveAt(grant, nowMs)) return { allowed: false, reason: 'inactive-or-expired' };
  if (!matchesGrantScope(grant, request)) return { allowed: false, reason: 'scope-mismatch' };
  return { allowed: true, grantId };
}

/** @param {any} value */
function extractNeedsYouId(value) {
  if (!value || typeof value !== 'object') return '';
  return String(value.needsYouId ?? value.itemUid ?? value.id ?? '').trim();
}

/**
 * Race an async provider operation with `AbortSignal` so mid-flight aborts
 * resolve immediately without leaking abort listeners.
 * @template T
 * @param {Promise<T> | T} operation
 * @param {AbortSignal | null | undefined} signal
 * @returns {Promise<T | { ok: false, aborted: true }>}
 */
export async function raceWithAbort(operation, signal) {
  if (signal?.aborted) return { ok: false, aborted: true };
  if (!signal) return operation;
  /** @type {() => void} */
  let onAbort = () => {};
  const abortPromise = new Promise((resolve) => {
    onAbort = () => resolve({ ok: false, aborted: true });
    signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    return await Promise.race([Promise.resolve(operation), abortPromise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

/** @param {any} value @param {string} [needsYouId] */
function interpretInteractiveNeedsYouResult(value, needsYouId) {
  if (!value || typeof value !== 'object') return { ok: false };
  if (value.aborted === true) return { ok: false, aborted: true };
  if (value.status === 'needs_you' || value.queued === true || value.pending === true) {
    return {
      ok: false,
      needsYou: true,
      pending: true,
      status: 'needs_you',
      ...(needsYouId ? { needsYouId } : {}),
      error: NEEDS_YOU_PENDING_TEXT,
    };
  }
  const declined = value.declined === true
    || value.rejected === true
    || value.decision === 'declined'
    || value.decision === 'rejected'
    || value.status === 'declined'
    || value.status === 'rejected';
  if (declined) return { ok: false, declined: true, status: 'declined' };
  const approved = value.ok === true
    || value.approved === true
    || value.decision === 'approved'
    || value.status === 'approved';
  if (approved) return { ...value, ok: true, via: value.via ?? 'needs-you' };
  return { ok: false };
}

/**
 * @param {any[]} auditLog
 * @param {any} auditEntry
 * @param {((entry: any) => any) | undefined} onAudit
 */
async function recordStandingGrantAudit(auditLog, auditEntry, onAudit) {
  auditLog.push(auditEntry);
  if (auditLog.length > MAX_AUDIT_ENTRIES) {
    auditLog.splice(0, auditLog.length - MAX_AUDIT_ENTRIES);
  }
  if (typeof onAudit === 'function') {
    await onAudit(auditEntry);
  }
}

/** @param {ReturnType<typeof normalizeConfirmationRequest>} request @param {any} context @param {string} grantId @param {number} nowMs */
function buildStandingGrantAuditEntry(request, context, grantId, nowMs) {
  return Object.freeze({
    type: 'standing_grant_used',
    decision: 'allowed',
    via: 'standing-grant',
    grantId,
    tool: request.tool,
    action: request.action,
    effect: request.effect,
    scope: request.scope,
    turnKind: 'unattended-pulse',
    sessionId: context?.exec?.agent?.id ?? context?.exec?.agent?.session?.id ?? null,
    rpcId: context?.origin?.message?.data?.source?.rpcId ?? null,
    timestamp: new Date(nowMs).toISOString(),
  });
}

/**
 * Create the headless cloud confirmation provider:
 * - Interactive turns route to `enqueueNeedsYou` (Web/Desktop/Mobile/IM approval).
 * - Unattended pulse turns pass ONLY on verified `standing-grant` hits (audited);
 *   misses queue `needs_you` or fail closed cleanly.
 * @param {{
 *   enqueueNeedsYou?: (request: any, context: any) => Promise<any> | any,
 *   checkStandingGrant?: (request: any, context: any) => Promise<any> | any,
 *   onAudit?: (entry: any) => Promise<void> | void,
 *   unattendedPolicy?: 'needs_you' | 'deny',
 *   now?: () => number,
 * }} [options]
 */
export function createCloudConfirmationProvider({
  enqueueNeedsYou,
  checkStandingGrant,
  onAudit,
  unattendedPolicy = 'needs_you',
  now = () => Date.now(),
} = {}) {
  /** @type {any[]} */
  const auditLog = [];

  /** @param {ReturnType<typeof normalizeConfirmationRequest>} normalized @param {any} context */
  async function handleUnattended(normalized, context) {
    const signal = context.signal;
    if (typeof checkStandingGrant === 'function') {
      let rawGrant = null;
      try {
        rawGrant = await checkStandingGrant(normalized, context);
      } catch {
        rawGrant = null;
      }
      if (signal?.aborted) return { ok: false, aborted: true };
      const verified = verifyStandingGrantDecision(rawGrant, normalized, now());
      if (verified.allowed) {
        const audit = buildStandingGrantAuditEntry(normalized, context, verified.grantId, now());
        await recordStandingGrantAudit(auditLog, audit, onAudit);
        return { ok: true, via: 'standing-grant', grantId: verified.grantId, audit };
      }
    }
    if (unattendedPolicy === 'deny' || typeof enqueueNeedsYou !== 'function') {
      return { ok: false, unattended: true, error: UNATTENDED_REFUSAL_TEXT };
    }
    try {
      const queued = await enqueueNeedsYou(normalized, {
        ...context,
        unattended: true,
        reason: 'standing_grant_miss',
      });
      if (signal?.aborted) return { ok: false, aborted: true };
      if (!queued || typeof queued !== 'object' || queued.rejected === true || queued.queued === false) {
        return { ok: false, unattended: true, error: UNATTENDED_REFUSAL_TEXT };
      }
      const needsYouId = extractNeedsYouId(queued);
      return {
        ok: false,
        unattended: true,
        needsYou: true,
        status: 'needs_you',
        ...(needsYouId ? { needsYouId } : {}),
        error: NEEDS_YOU_PENDING_TEXT,
      };
    } catch {
      return signal?.aborted
        ? { ok: false, aborted: true }
        : { ok: false, unattended: true, error: UNATTENDED_REFUSAL_TEXT };
    }
  }

  /** @param {ReturnType<typeof normalizeConfirmationRequest>} normalized @param {any} context */
  async function handleInteractive(normalized, context) {
    const signal = context.signal;
    if (typeof enqueueNeedsYou !== 'function') {
      return { ok: false, reason: 'needs-you-unavailable' };
    }
    let response;
    try {
      response = await enqueueNeedsYou(normalized, {
        ...context,
        unattended: false,
        reason: 'interactive_confirm',
      });
    } catch {
      return signal?.aborted ? { ok: false, aborted: true } : { ok: false, reason: 'enqueue-failed' };
    }
    if (signal?.aborted) return { ok: false, aborted: true };
    return interpretInteractiveNeedsYouResult(response, extractNeedsYouId(response));
  }

  return Object.freeze({
    kind: 'cloud',
    getAuditLog: () => structuredClone(auditLog),
    /**
     * @param {any} request
     * @param {{ signal?: AbortSignal | null, exec?: any, origin?: any, unattended?: boolean }} [context]
     */
    async confirm(request, context = {}) {
      const signal = context.signal;
      if (signal?.aborted) return { ok: false, aborted: true };
      if (isNonOwnerImTurn(context.exec)) {
        return { ok: false, nonOwnerIm: true, error: NON_OWNER_IM_REFUSAL_TEXT };
      }
      const normalized = normalizeConfirmationRequest(request);
      const unattended = context.unattended === true || isUnattendedPulseTurn(context.exec);
      return unattended
        ? handleUnattended(normalized, context)
        : handleInteractive(normalized, context);
    },
  });
}

const CONFIRM_AUDIT_MAX_BYTES = 2 * 1024 * 1024;
const AUDIT_TEXT_LIMIT = 1000;

/** @param {unknown} value */
function redactConfirmAuditRecord(value) {
  try {
    return redactValue(value, /** @type {any} */ ({
      profile: 'audit',
      marker: REDACTED_MARKER,
      maxDepth: 6,
      maxArrayLength: 50,
      maxStringLength: AUDIT_TEXT_LIMIT,
    }));
  } catch {
    return { ts: new Date().toISOString(), error: REDACTION_FAILURE_TEXT };
  }
}

/** @param {string} filePath @param {Record<string, unknown>} entry */
function appendRedactedConfirmAudit(filePath, entry) {
  if (!filePath) return;
  try {
    const record = redactConfirmAuditRecord(entry);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    try {
      if (fs.statSync(filePath).size >= CONFIRM_AUDIT_MAX_BYTES) {
        fs.renameSync(filePath, `${filePath}.1`);
      }
    } catch { /* Missing file or rotation skipped; proceed to append. */ }
    fs.appendFileSync(filePath, `${JSON.stringify(record)}\n`, 'utf8');
  } catch {
    // Best-effort audit persistence must never break confirmation outcomes.
  }
}

/** @param {any} session */
function hasOpenTurnInSession(session) {
  if (!session || typeof session.snapshotEvents !== 'function') return true;
  let events;
  try {
    events = session.snapshotEvents();
  } catch {
    return true;
  }
  if (!Array.isArray(events)) return true;
  let open = false;
  for (const ev of events) {
    if (ev?.type === 'turn/start') open = true;
    else if (ev?.type === 'turn/end') open = false;
  }
  return open;
}

/** @param {any[]} rawFields */
function collectExplicitApprovalFields(rawFields) {
  /** @type {Array<{ label: string, value: string }>} */
  const fields = [];
  for (const f of rawFields.slice(0, 12)) {
    const label = String(f && f.label ? f.label : '').trim();
    const value = String(f && f.value ? f.value : '').trim();
    if (label && value) fields.push({ label: label.slice(0, 80), value: value.slice(0, 400) });
  }
  return fields;
}

/** @param {ReturnType<typeof normalizeConfirmationRequest>} normalized */
function parseDetailLinesToFields(normalized) {
  /** @type {Array<{ label: string, value: string }>} */
  const fields = [];
  if (normalized.action) fields.push({ label: '操作', value: normalized.action });
  if (normalized.effect) fields.push({ label: '影响', value: normalized.effect });
  if (normalized.scope) fields.push({ label: '范围', value: normalized.scope.slice(0, 200) });
  for (const rawLine of normalized.details.split(/\r?\n/u)) {
    if (fields.length >= 12) break;
    const line = rawLine.trim();
    if (!line) continue;
    const sepMatch = /^([^:：]{1,40})[:：]\s*(.+)$/u.exec(line);
    fields.push(sepMatch
      ? { label: sepMatch[1].trim(), value: sepMatch[2].trim().slice(0, 400) }
      : { label: '详情', value: line.slice(0, 400) });
  }
  return fields;
}

/** @param {any} rawRequest @param {ReturnType<typeof normalizeConfirmationRequest>} normalized @param {any} agent */
function buildStructuredApprovalDetails(rawRequest, normalized, agent) {
  const fallbackSummary = normalized.action ? `${normalized.tool} (${normalized.action})` : normalized.tool;
  const summary = String(normalized.summary || fallbackSummary).trim().slice(0, 400);
  const headerCwd = agent && agent.session && agent.session.header ? agent.session.header.cwd : '';
  const cwdRaw = (rawRequest && rawRequest.cwd) || headerCwd || '';
  const cwd = typeof cwdRaw === 'string' && cwdRaw.trim() ? cwdRaw.trim() : undefined;
  const fields = Array.isArray(rawRequest && rawRequest.fields)
    ? collectExplicitApprovalFields(rawRequest.fields)
    : parseDetailLinesToFields(normalized);
  return {
    ...(summary ? { summary } : {}),
    ...(cwd ? { cwd } : {}),
    ...(fields.length > 0 ? { fields } : {}),
  };
}

/** @param {string} outcome @param {AbortSignal | null | undefined} signal */
function mapHarnessApprovalOutcome(outcome, signal) {
  if (outcome === 'allowed-once') return { ok: true, via: 'harness-approval', outcome };
  if (outcome === 'cancelled') {
    return { ok: false, aborted: Boolean(signal?.aborted), cancelled: true, via: 'harness-approval', outcome };
  }
  if (outcome === 'rejected') return { ok: false, declined: true, via: 'harness-approval', outcome };
  return { ok: false, unavailable: true, via: 'harness-approval', outcome: outcome || 'unavailable' };
}

/** @param {any} request @param {any} context @param {any} hostCtx */
function resolveInlineApprovalTarget(request, context, hostCtx) {
  const wantsAlways = Boolean(request && (request.allowAlways === true || request.grantMode === 'always'))
    || context.preferDesktopFallback === true;
  if (wantsAlways) return null;
  const agent = context.exec ? (context.exec.agent ?? null) : null;
  if (!agent) return null;
  const approvalSvc = readCordisService(agent.ctx, 'approval') ?? readCordisService(hostCtx, 'approval');
  if (!approvalSvc || typeof approvalSvc.request !== 'function') return null;
  if (!hasOpenTurnInSession(agent.session)) return null;
  return { agent, approvalSvc };
}

/** @param {any} request @param {any} context */
function checkPreConfirmBlock(request, context) {
  void request;
  if (context.signal && context.signal.aborted) return { ok: false, aborted: true };
  if (isNonOwnerImTurn(context.exec)) {
    return { ok: false, nonOwnerIm: true, error: NON_OWNER_IM_REFUSAL_TEXT };
  }
  if (context.unattended === true || isUnattendedPulseTurn(context.exec)) {
    return { ok: false, unattended: true, error: UNATTENDED_REFUSAL_TEXT };
  }
  return null;
}

/** @param {any} approvalSvc @param {any} agent @param {any} normalized @param {any} details @param {any} context */
function buildApprovalServiceRequest(approvalSvc, agent, normalized, details, context) {
  const exec = context.exec || {};
  return approvalSvc.request({
    agent,
    toolName: normalized.tool || String(exec.name ?? 'confirm'),
    ...(exec.callId !== undefined ? { callId: exec.callId } : {}),
    reason: normalized.summary || normalized.details || `Confirm ${normalized.tool}`,
    details,
    explicitConfirm: true,
    ...(context.signal ? { signal: context.signal } : {}),
  });
}

/**
 * Create a Harness inline-approval `ConfirmationProvider` using
 * `ctx.approval.request({ ..., explicitConfirm: true, callId, details })` for
 * open-turn interactive bot tool confirmations, writing redacted entries to
 * `confirm-audit.jsonl`, while keeping `/desktop/confirm` fallback for non-turn
 * actions and `always` grants, and `/desktop/show-secret` for secrets.
 * @param {{
 *   ctx?: any,
 *   getCtx?: (() => any) | null,
 *   fallbackProvider?: any,
 *   dshHome?: string,
 *   auditLogPath?: string,
 *   onAudit?: (entry: any) => void,
 *   now?: () => number,
 * }} [options]
 */
export function createHarnessApprovalConfirmationProvider({
  ctx = null,
  getCtx = null,
  fallbackProvider = DEFAULT_DESKTOP_PROVIDER,
  dshHome = '',
  auditLogPath = '',
  onAudit = undefined,
  now = () => Date.now(),
} = {}) {
  const resolveAuditPath = () => {
    if (auditLogPath) return path.resolve(auditLogPath);
    const home = String(dshHome || process.env.DSH_HOME || '').trim();
    return home ? path.join(home, 'logs', 'confirm-audit.jsonl') : '';
  };

  /** @param {ReturnType<typeof normalizeConfirmationRequest>} normalized @param {any} result @param {any} context @param {any} details */
  const writeAudit = (normalized, result, context, details) => {
    const exec = context && context.exec ? context.exec : {};
    const agent = exec.agent || null;
    const sessionId = (agent && agent.session && agent.session.id) || (agent && agent.id) || null;
    const decision = result.ok ? 'allowed' : (result.declined ? 'declined' : (result.aborted ? 'aborted' : 'denied'));
    const entry = {
      ts: new Date(now()).toISOString(), channel: 'harness-approval',
      tool: normalized.tool, action: normalized.action, effect: normalized.effect,
      scope: normalized.scope, summary: normalized.summary, details,
      callId: exec.callId ?? null, sessionId, decision, outcome: result.outcome ?? null,
    };
    appendRedactedConfirmAudit(resolveAuditPath(), entry);
    if (typeof onAudit === 'function') {
      try { onAudit(redactConfirmAuditRecord(entry)); } catch { /* Best-effort audit hook. */ }
    }
  };

  return Object.freeze({
    kind: 'harness-approval',
    /**
     * @param {any} request
     * @param {{ signal?: AbortSignal | null, exec?: any, unattended?: boolean, preferDesktopFallback?: boolean }} [context]
     */
    async confirm(request, context = {}) {
      const blocked = checkPreConfirmBlock(request, context);
      if (blocked) return blocked;

      const hostCtx = typeof getCtx === 'function' ? getCtx() : ctx;
      const target = resolveInlineApprovalTarget(request, context, hostCtx);
      if (!target) return fallbackProvider.confirm(request, context);

      const normalized = normalizeConfirmationRequest(request);
      const details = buildStructuredApprovalDetails(request, normalized, target.agent);
      try {
        const outcome = await buildApprovalServiceRequest(target.approvalSvc, target.agent, normalized, details, context);
        const mapped = mapHarnessApprovalOutcome(outcome, context.signal);
        writeAudit(normalized, mapped, context, details);
        return mapped;
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err ?? '');
        if (/outside an open turn/iu.test(errMsg)) {
          return fallbackProvider.confirm(request, context);
        }
        const aborted = Boolean(context.signal && context.signal.aborted);
        const failed = aborted
          ? { ok: false, aborted: true, via: 'harness-approval', outcome: 'cancelled' }
          : { ok: false, via: 'harness-approval', outcome: 'unavailable' };
        writeAudit(normalized, failed, context, details);
        return failed;
      }
    },
    /**
     * Preserve `/desktop/show-secret` channel for secret display.
     * @param {any} request
     * @param {{ signal?: AbortSignal | null }} [context]
     */
    async showSecret(request, context = {}) {
      if (typeof fallbackProvider?.showSecret === 'function') {
        return fallbackProvider.showSecret(request, context);
      }
      return DEFAULT_DESKTOP_PROVIDER.showSecret(request, context);
    },
  });
}

/**
 * Install a Harness inline-approval confirmation provider behind explicit
 * `withConfirmationProvider` (Cloud ALS) and `setConfirmationProvider` overrides,
 * returning an order-independent disposer for host/runtime teardown.
 * @param {Parameters<typeof createHarnessApprovalConfirmationProvider>[0]} [options]
 * @returns {() => void}
 */
export function installHarnessApprovalConfirmationProvider(options = {}) {
  const state = getProviderState();
  const provider = createHarnessApprovalConfirmationProvider(options);
  state.harnessProviders.push(provider);
  let disposed = false;
  return () => {
    if (disposed) return;
    disposed = true;
    const idx = state.harnessProviders.lastIndexOf(provider);
    if (idx >= 0) state.harnessProviders.splice(idx, 1);
  };
}
