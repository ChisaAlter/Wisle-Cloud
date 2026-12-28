/**
 * Bot Automations & one-shot Waits runtime service (RRULE/Cron/IANA, durable claims,
 * folder watcher, signed webhooks, budget guard, NO_REPLY suppression, result routing).
 */
import crypto from 'node:crypto';
import {
  isStrictlyQuietResult,
  normalizeQuietDelivery,
} from '../../src/shared/bot-quiet-result.js';
import { collectDueScheduleSlots, computeNextScheduleAt } from './cron-rrule.js';
import { createFolderWatcher } from './folder-watcher.js';
import { ingestWebhookEvent, resolveWebhookDispatchPlan } from './automations-webhook.js';
import { assertBotLeaseActive, checkFencedAutomationSlot, claimFencedCronSlot, isBotPlacementWritable } from './fencing-guard.js';
import { isMigratedToDshSchedule } from './schedules-bridge.js';
import {
  DEFAULT_LAUNCH_DELIVER_TIMEOUT_MS,
  DEFAULT_LAUNCH_FIRST_PACKET_TIMEOUT_MS,
  DEFAULT_LAUNCH_PREPARE_TIMEOUT_MS,
  DEFAULT_RECOVERY_WINDOW_MS,
  buildAutomationPrompt,
  evaluateBudgetGuard,
  executePhasedAutomationTurn,
  normalizeTriggers,
  positiveTimeoutOr,
  recoverInterruptedClaims,
  resolveAutomationServiceConfig,
  resolveUpdatedNextRunAt,
  routeAutomationOutcome,
} from './automations-recovery.js';
import {
  computeCronStaggerMs,
  computeNextRunAt,
  computeSafeNextRunAt,
  invalidArg,
  isSharedTurnCompleted,
  isSharedTurnMerged,
  normalizeAutomationCreate,
  parseScheduleExpression,
  resolveGroupDestination,
  shouldAutoDeleteOnce,
  validateIntervalMinutes,
  validateTimezone,
} from './automations-schedule.js';

export {
  DEFAULT_LAUNCH_DELIVER_TIMEOUT_MS,
  DEFAULT_LAUNCH_FIRST_PACKET_TIMEOUT_MS,
  DEFAULT_LAUNCH_PREPARE_TIMEOUT_MS,
  DEFAULT_RECOVERY_WINDOW_MS,
  computeCronStaggerMs,
  computeNextRunAt,
  parseScheduleExpression,
};

const SCHEDULER_TICK_MS = 60_000;
export const DEFAULT_MISSED_RUN_GRACE_MS = 15 * 60_000;

/** @param {Record<string, any>} deps */
export function createAutomationsService(deps) {
  const { db = null, botsStore, workStore, sessionRuntime, eventBus } = deps;
  const nowFn = typeof deps.now === 'function' ? deps.now : () => Date.now();
  /** @type {(err: unknown, ctx?: Record<string, any>) => void} */
  const reportError = typeof deps.onError === 'function'
    ? deps.onError
    : (err, ctx) => { console.error('[dsh-bots:automations]', ctx?.phase ?? '', err); };
  const cfg = resolveAutomationServiceConfig(deps);
  const { missedRunGraceMs, timeouts, recoveryWindowMs, recoverySpacingMs } = cfg;
  const groupsServiceOf = () => (
    typeof deps.getGroupsService === 'function' ? deps.getGroupsService() : (deps.groupsService ?? null)
  );
  /** @type {Set<string>} */
  const runningIds = new Set();
  /** @type {Map<string, Promise<any>>} */
  const inFlightByAuto = new Map();
  const bootEpoch = `boot-${process.pid}-${crypto.randomUUID().slice(0, 12)}`;
  /** @type {Set<string>} */
  const activeClaimIds = new Set();
  let lastManualSlot = 0;
  let closed = false;
  /** @type {Promise<any> | null} */
  let recoveryInFlight = null;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let startupRecoveryTimer = null;

  // Startup recovery: mark any crash-interrupted claimed/running slots as `interrupted`.
  const startupRecovery = typeof workStore.markInterruptedAutomationClaims === 'function'
    ? workStore.markInterruptedAutomationClaims(nowFn(), { excludeBootEpoch: bootEpoch })
    : { count: 0, claimIds: [] };
  if (startupRecovery.count > 0) {
    eventBus.emit({ botIds: [], kinds: ['automations'] });
  }
  /** @param {string} botId */
  function requireBot(botId) {
    const bot = botsStore.getBot(botId);
    if (!bot) throw Object.assign(new Error(`Bot not found: ${botId}`), { code: 'bot_not_found' });
    return bot;
  }

  /** @param {number} slotAt */
  function syncSlotWatermark(slotAt) {
    if (typeof slotAt === 'number' && Number.isFinite(slotAt) && slotAt > lastManualSlot) {
      lastManualSlot = Math.trunc(slotAt);
    }
  }

  /** @param {number} now */
  function nextUniqueSlotAt(now) {
    const base = Math.trunc(now);
    lastManualSlot = base > lastManualSlot ? base : lastManualSlot + 1;
    return lastManualSlot;
  }

  const watcherEnabled = deps.enableFolderWatcher !== undefined
    ? Boolean(deps.enableFolderWatcher)
    : (deps.enableScheduler !== false || typeof deps.watchFactory === 'function');

  const folderWatcher = watcherEnabled
    ? createFolderWatcher({
      debounceMs: deps.folderDebounceMs,
      watchFactory: deps.watchFactory,
      onError: (err, ctx) => reportError(err, { phase: 'folder_watcher', ...ctx }),
      onChange: (event) => handleFolderEvent(event),
    })
    : null;

  function syncFolderWatches() {
    if (!folderWatcher) return [];
    return folderWatcher.syncWatches(workStore.listAutomations({ enabledOnly: true }));
  }

  function list({ botId = null, enabledOnly = false } = {}) {
    return workStore.listAutomations({ botId, enabledOnly });
  }

  /** @param {any} params @param {number} [now] */
  function create(params, now = nowFn()) {
    const bot = requireBot(params?.botId);
    if (db) assertBotLeaseActive(db, bot.id, params?.leaseEpoch);
    const normalized = normalizeAutomationCreate(params, bot.id, now);
    if (params?.triggers !== undefined) {
      normalized.triggers = normalizeTriggers(params.triggers);
    }
    const saved = workStore.upsertAutomation(normalized, now);
    syncFolderWatches();
    eventBus.emit({ botIds: [bot.id], kinds: ['automations'] });
    return saved;
  }

  /** @param {any} current @param {Record<string, any>} patch @param {number} now */
  function persistAutomationState(current, patch, now) {
    const merged = {
      ...current,
      ...patch,
      id: current.id,
      botId: current.botId,
      createdAt: current.createdAt,
    };
    const needsNullClear = (
      (Object.prototype.hasOwnProperty.call(patch, 'nextRunAt') && patch.nextRunAt === null && current.nextRunAt !== null)
      || (Object.prototype.hasOwnProperty.call(patch, 'lastError') && patch.lastError === null && current.lastError !== null)
    );
    if (needsNullClear && typeof workStore.withTransaction === 'function') {
      return workStore.withTransaction(() => workStore.upsertAutomation(merged, now));
    }
    return workStore.upsertAutomation(merged, now);
  }

  /** @param {string} id @param {Record<string, any>} [patch] @param {number} [now] */
  function update(id, patch = {}, now = nowFn()) {
    const current = workStore.getAutomation(id);
    if (!current) throw Object.assign(new Error(`Automation not found: ${id}`), { code: 'not_found' });
    if (db) assertBotLeaseActive(db, current.botId, patch?.leaseEpoch);
    /** @type {Record<string, any>} */
    const nextPatch = { ...patch };
    if (nextPatch.rrule !== undefined && nextPatch.schedule === undefined) {
      nextPatch.schedule = nextPatch.rrule;
    }
    if (nextPatch.triggers !== undefined) {
      nextPatch.triggers = normalizeTriggers(nextPatch.triggers);
    }
    const merged = { ...current, ...nextPatch, id: current.id, botId: current.botId };
    if (merged.timezone !== undefined) merged.timezone = validateTimezone(merged.timezone);
    if (typeof merged.schedule === 'string' && merged.schedule.trim()) {
      parseScheduleExpression(merged.schedule);
    }
    validateIntervalMinutes(merged.intervalMinutes);
    merged.nextRunAt = resolveUpdatedNextRunAt(merged, nextPatch, now);
    const saved = persistAutomationState(current, merged, now);
    syncFolderWatches();
    eventBus.emit({ botIds: [saved.botId], kinds: ['automations'] });
    return saved;
  }

  /** @param {string} id */
  function remove(id) {
    const current = workStore.getAutomation(id);
    if (!current) return { deleted: false };
    if (db) assertBotLeaseActive(db, current.botId);
    const deleted = workStore.deleteAutomation(id);
    if (deleted) {
      syncFolderWatches();
      eventBus.emit({ botIds: [current.botId], kinds: ['automations'] });
    }
    return { deleted };
  }

  /** @param {string} triggerKind */
  function resolveAutomationSourceKind(triggerKind) {
    if (triggerKind === 'webhook') return 'dsh-bots:webhook';
    if (triggerKind === 'folder') return 'dsh-bots:folder';
    return 'dsh-bots:automation';
  }

  /** @param {any} auto @param {any} bot @param {{ groupId: string, threadId: string } | null} groupDest @param {string} prompt @param {string | null} [claimId] @param {string} [triggerKind] */
  async function executeAutomationTurn(auto, bot, groupDest, prompt, claimId = null, triggerKind = 'schedule') {
    return executePhasedAutomationTurn({
      auto,
      bot,
      groupDest,
      prompt,
      claimId,
      triggerKind,
      sourceKind: resolveAutomationSourceKind(triggerKind),
      groupsSvc: groupsServiceOf(),
      sessionRuntime,
      workStore,
      ctx: deps.ctx ?? null,
      nowFn,
      timeouts,
      isClosed: () => closed,
    });
  }

  /** @param {any} auto @param {boolean} ok @param {string | null} lastError @param {number} now @param {number | null | undefined} [nextRunAtOverride] */
  function settleAutomationAfterRun(auto, ok, lastError, now, nextRunAtOverride = undefined) {
    const isOnce = Boolean(auto.once);
    const nextEnabled = isOnce ? false : auto.enabled;
    const nextRunAt = nextEnabled
      ? (nextRunAtOverride !== undefined ? nextRunAtOverride : computeNextRunAt({ ...auto, lastRunAt: now }, now))
      : null;
    const lastStatus = ok ? 'completed' : 'failed';

    if (ok && shouldAutoDeleteOnce(auto)) {
      const cleanedUp = workStore.deleteAutomation(auto.id);
      return { lastStatus, nextRunAt, cleanedUp };
    }
    const latestAuto = workStore.getAutomation(auto.id) ?? auto;
    persistAutomationState(latestAuto, { enabled: nextEnabled, lastRunAt: now, lastStatus, lastError, nextRunAt }, now);
    return { lastStatus, nextRunAt, cleanedUp: false };
  }

  /** @param {any} auto @param {any} bot @param {string} runId @param {any} claim @param {unknown} error @param {number} now */
  function handleAutomationRunFailure(auto, bot, runId, claim, error, now) {
    const msg = error instanceof Error ? error.message : String(error);
    workStore.updateAutomationClaim?.(claim.claimId, { status: 'failed', error: msg }, now);
    const isOnce = Boolean(auto.once);
    const nextEnabled = isOnce ? false : auto.enabled;
    const nextRunAt = nextEnabled ? computeSafeNextRunAt({ ...auto, lastRunAt: now }, now) : null;
    const latestAuto = workStore.getAutomation(auto.id) ?? auto;
    persistAutomationState(latestAuto, { enabled: nextEnabled, lastRunAt: now, lastStatus: 'failed', lastError: msg, nextRunAt }, now);
    eventBus.emit({ botIds: [bot.id], kinds: ['automations'] });
    return { ok: false, runId, claimId: claim.claimId, automationId: auto.id, status: 'failed', error: msg };
  }

  /** @param {any} auto @param {any} bot @param {any} claim @param {string | null} targetSessionId @param {any} turn @param {any} opts */
  function recordInterruptedLaunchClaim(auto, bot, claim, targetSessionId, turn, opts) {
    const { now, runId, triggerKind, coalescedCount, nextRunAtOverride } = opts;
    const phase = String(turn?.phase || 'launch');
    const errCode = String(turn?.error || `launch_timeout:${phase}`);
    workStore.updateAutomationClaim?.(claim.claimId, {
      status: 'interrupted',
      sessionId: targetSessionId,
      error: errCode,
    }, now);
    const nextRunAt = nextRunAtOverride !== undefined
      ? nextRunAtOverride
      : (auto.once ? auto.nextRunAt : computeSafeNextRunAt({ ...auto, lastRunAt: now }, now));
    const latestAuto = workStore.getAutomation(auto.id) ?? auto;
    persistAutomationState(latestAuto, {
      enabled: auto.enabled,
      lastRunAt: now,
      lastStatus: 'interrupted',
      lastError: errCode,
      nextRunAt,
    }, now);
    eventBus.emit({ botIds: [bot.id], kinds: ['automations', 'chats'] });
    return {
      ok: false,
      interrupted: true,
      timedOut: Boolean(turn?.timedOut),
      phase,
      runId,
      claimId: claim.claimId,
      coalescedCount,
      triggerKind,
      automationId: auto.id,
      sessionId: targetSessionId,
      status: 'interrupted',
      nextRunAt,
      error: errCode,
    };
  }

  /** @param {any} auto @param {any} bot @param {any} claim @param {any} opts */
  async function executeClaimedAutomation(auto, bot, claim, opts) {
    const { now, runId, triggerKind, coalescedCount, nextRunAtOverride, triggerContext } = opts;
    workStore.updateAutomationClaim?.(claim.claimId, { status: 'running', runId }, now);

    const groupDest = resolveGroupDestination(auto);
    const prompt = buildAutomationPrompt(auto, { triggerKind, coalescedCount, triggerContext });
    const { targetSessionId, turn } = await executeAutomationTurn(auto, bot, groupDest, prompt, claim.claimId, triggerKind);
    if (closed) {
      return { ok: false, closed: true, runId, claimId: claim.claimId, automationId: auto.id };
    }
    if (turn?.interrupted || turn?.timedOut) {
      return recordInterruptedLaunchClaim(auto, bot, claim, targetSessionId, turn, opts);
    }
    const merged = isSharedTurnMerged(turn);
    const ok = isSharedTurnCompleted(turn);
    const rawReply = String(turn?.reply ?? '').trim();
    const normalizedQuiet = normalizeQuietDelivery(rawReply);
    const cleanReply = normalizedQuiet.text.trim();
    const quiet = ok && (turn?.silent === true || turn?.presentation === 'silent' || isStrictlyQuietResult(rawReply) || !cleanReply);
    const lastError = ok ? null : (turn?.error || 'turn-failed');

    const { routed, deliveredTo } = await routeAutomationOutcome({
      deps,
      groupsSvc: groupsServiceOf(),
      sessionRuntime,
      eventBus,
      auto,
      bot,
      targetSessionId,
      groupDest,
      ok,
      quiet,
      cleanReply,
    });

    workStore.updateAutomationClaim?.(claim.claimId, {
      status: ok ? 'completed' : 'failed',
      sessionId: targetSessionId,
      error: lastError,
    }, now);

    const { lastStatus, nextRunAt, cleanedUp } = settleAutomationAfterRun(auto, ok, lastError, now, nextRunAtOverride);
    eventBus.emit({ botIds: [bot.id], kinds: ['automations', 'chats'] });
    return {
      ok, runId, claimId: claim.claimId, coalescedCount, triggerKind, automationId: auto.id,
      sessionId: targetSessionId, reply: cleanReply, quiet, merged, status: lastStatus,
      routed, delivered: Boolean(deliveredTo), deliveredTo, cleanedUp, nextRunAt, error: lastError,
    };
  }

  /** @param {any} auto @param {any} bot @param {any} claim @param {any} budgetCheck @param {any} options @param {number} now */
  function recordBudgetSkip(auto, bot, claim, budgetCheck, options, now) {
    const fallbackNext = options.nextRunAtOverride !== undefined
      ? options.nextRunAtOverride
      : computeNextRunAt({ ...auto, lastRunAt: now }, now);
    const deferredNext = budgetCheck.deferUntilMs && budgetCheck.deferUntilMs > now
      ? budgetCheck.deferUntilMs
      : fallbackNext;
    workStore.updateAutomationClaim?.(claim.claimId, { status: 'skipped_budget', error: budgetCheck.reason }, now);
    persistAutomationState(auto, {
      lastStatus: 'skipped_budget', lastError: budgetCheck.reason, nextRunAt: auto.enabled ? deferredNext : auto.nextRunAt,
    }, now);
    eventBus.emit({ botIds: [bot.id], kinds: ['automations'] });
    return {
      ok: false, skipped: true, reason: 'skipped_budget', budgetReason: budgetCheck.reason,
      deferUntilMs: budgetCheck.deferUntilMs ?? null, claimId: claim.claimId, automationId: auto.id,
    };
  }

  /** @param {any} auto @param {any} bot @param {string} runId @param {Record<string, any>} options @param {number} now */
  function acquireAutomationClaim(auto, bot, runId, options, now) {
    if (db) assertBotLeaseActive(db, bot.id, options.leaseEpoch);
    if (options.preClaimed?.claimId) {
      syncSlotWatermark(options.preClaimed.slotAt);
      const dup = Number.isFinite(options.preClaimed.slotAt)
        ? checkFencedAutomationSlot(db, { botId: bot.id, automationId: auto.id, slotAt: options.preClaimed.slotAt, leaseEpoch: options.leaseEpoch, claimId: String(options.preClaimed.claimId), now })
        : null;
      return dup ?? { claimed: true, claim: options.preClaimed };
    }
    if (typeof workStore.claimAutomationSlot !== 'function') {
      throw Object.assign(new Error('Durable workStore.claimAutomationSlot is required to execute automations'), { code: 'durable_claim_unavailable' });
    }
    const hasExplicitSlot = Number.isFinite(options.slotAt);
    const slotAt = hasExplicitSlot ? Math.trunc(options.slotAt) : nextUniqueSlotAt(now);
    const claimId = crypto.randomUUID();
    const dup = hasExplicitSlot
      ? checkFencedAutomationSlot(db, { botId: bot.id, automationId: auto.id, slotAt, leaseEpoch: options.leaseEpoch, claimId, now })
      : null;
    if (dup) return dup;
    const res = workStore.claimAutomationSlot({
      claimId, automationId: auto.id, botId: bot.id, slotAt, autoSlot: !hasExplicitSlot,
      triggerKind: options.triggerKind || 'manual', coalescedCount: Math.max(1, Math.trunc(options.coalescedCount ?? 1)),
      runId, triggerContext: options.triggerContext ?? null, bootEpoch,
    }, now);
    if (res?.claim?.slotAt !== undefined) {
      syncSlotWatermark(res.claim.slotAt);
      if (db && !hasExplicitSlot && res.claimed) {
        claimFencedCronSlot(db, { botId: bot.id, automationId: auto.id, slotAt: res.claim.slotAt, leaseEpoch: options.leaseEpoch, claimId: String(res.claim.claimId), now });
      }
    }
    return res;
  }

  /** @param {Record<string, any>} options */
  function resolveRunId(options) {
    if (typeof options.runId === 'string' && options.runId.trim()) return options.runId.trim();
    if (options.preClaimed?.runId) return String(options.preClaimed.runId);
    return `run-${crypto.randomUUID().slice(0, 12)}`;
  }

  /** @param {string} autoId @param {Promise<void>} slotDone @param {() => void} releaseSlot @param {string | null} claimId */
  function releaseAutoSlot(autoId, slotDone, releaseSlot, claimId) {
    if (claimId) activeClaimIds.delete(claimId);
    if (inFlightByAuto.get(autoId) === slotDone) {
      inFlightByAuto.delete(autoId);
      runningIds.delete(autoId);
    }
    releaseSlot();
  }

  /** @param {any} executionPromise @param {{ auto: any, bot: any, runId: string, claimId: string }} meta */
  function attachBackgroundExecution(executionPromise, { auto, bot, runId, claimId }) {
    void executionPromise.then((/** @type {any} */ res) => {
      if (res && res.ok === false && !('closed' in res && res.closed)) {
        const errMsg = 'error' in res && res.error ? String(res.error) : 'automation_failed';
        reportError(new Error(errMsg), { phase: 'runNow:background', automationId: auto.id, botId: bot.id, runId });
      }
    }).catch((/** @type {unknown} */ error) => {
      reportError(error, { phase: 'runNow:background', automationId: auto.id, botId: bot.id, runId });
    });
    eventBus.emit({ botIds: [bot.id], kinds: ['automations'] });
    return { ok: true, started: true, background: true, runId, claimId, automationId: auto.id };
  }

  /** @param {string} autoId @param {boolean} isPreClaimed */
  function reserveAutoSlot(autoId, isPreClaimed) {
    const prevTail = isPreClaimed ? (inFlightByAuto.get(autoId) ?? null) : null;
    let releaseSlot = () => {};
    /** @type {Promise<void>} */
    const slotDone = new Promise((resolve) => { releaseSlot = resolve; });
    inFlightByAuto.set(autoId, slotDone);
    runningIds.add(autoId);
    return { prevTail, slotDone, releaseSlot };
  }

  /** @param {any} auto @param {any} bot @param {any} claim @param {any} opts @param {{ slotDone: Promise<void>, releaseSlot: () => void, claimId: string }} slot */
  function launchReservedExecution(auto, bot, claim, opts, slot) {
    return (async () => {
      try {
        return await executeClaimedAutomation(auto, bot, claim, opts);
      } catch (error) {
        if (closed) return { ok: false, closed: true, runId: opts.runId, claimId: slot.claimId, automationId: auto.id };
        return handleAutomationRunFailure(auto, bot, opts.runId, claim, error, opts.now);
      } finally {
        releaseAutoSlot(auto.id, slot.slotDone, slot.releaseSlot, slot.claimId);
      }
    })();
  }

  /** @param {string} id @param {Record<string, any>} options */
  function loadRunnableAutomation(id, options) {
    const auto = workStore.getAutomation(id);
    if (!auto) throw Object.assign(new Error(`Automation not found: ${id}`), { code: 'not_found' });
    const bot = requireBot(auto.botId);
    if (db) assertBotLeaseActive(db, bot.id, options.leaseEpoch);
    return { auto, bot };
  }
  /** @param {string} id @param {Record<string, any>} [options] */
  async function runNow(id, options = {}) {
    const now = Number.isFinite(options.now) ? options.now : nowFn();
    const triggerKind = options.triggerKind || 'manual';
    const coalescedCount = Math.max(1, Math.trunc(options.coalescedCount ?? 1));
    const { auto, bot } = loadRunnableAutomation(id, options);
    const isPreClaimed = Boolean(options.preClaimed?.claimId);
    if (!isPreClaimed && (runningIds.has(auto.id) || inFlightByAuto.has(auto.id))) return { ok: true, alreadyRunning: true, automationId: auto.id };
    const { prevTail, slotDone, releaseSlot } = reserveAutoSlot(auto.id, isPreClaimed);
    let activeClaimId = isPreClaimed ? String(options.preClaimed.claimId) : null;
    if (activeClaimId) activeClaimIds.add(activeClaimId);
    let handedOff = false;
    try {
      if (prevTail) await prevTail.catch(() => null);
      if (closed) return { ok: false, closed: true, claimId: activeClaimId, automationId: auto.id };
      const runId = resolveRunId(options);
      const claimRes = acquireAutomationClaim(auto, bot, runId, options, now);
      if (!claimRes.claimed) return { ok: true, deduplicated: true, alreadyClaimed: true, claimId: claimRes.claim.claimId, claim: claimRes.claim, automationId: auto.id };
      activeClaimId = String(claimRes.claim.claimId);
      activeClaimIds.add(activeClaimId);
      const budgetCheck = deps.budgetGuard ? await evaluateBudgetGuard(deps.budgetGuard, { botId: bot.id, automation: auto, triggerKind, now }) : { allowed: true };
      if (closed) return { ok: false, closed: true, runId, claimId: activeClaimId, automationId: auto.id };
      if (!budgetCheck.allowed) return recordBudgetSkip(auto, bot, claimRes.claim, budgetCheck, options, now);
      const executionPromise = launchReservedExecution(
        auto, bot, claimRes.claim,
        { now, runId, triggerKind, coalescedCount, nextRunAtOverride: options.nextRunAtOverride, triggerContext: options.triggerContext },
        { slotDone, releaseSlot, claimId: activeClaimId },
      );
      handedOff = true;
      return options.background === true ? attachBackgroundExecution(executionPromise, { auto, bot, runId, claimId: activeClaimId }) : executionPromise;
    } finally {
      if (!handedOff) releaseAutoSlot(auto.id, slotDone, releaseSlot, activeClaimId);
    }
  }

  /** @param {any} auto @param {number} lateMs @param {number} now */
  function skipMissedRun(auto, lateMs, now) {
    const isOnce = Boolean(auto.once);
    const nextRunAt = isOnce ? null : computeSafeNextRunAt(auto, now);
    if (shouldAutoDeleteOnce(auto)) {
      workStore.deleteAutomation(auto.id);
    } else {
      persistAutomationState(auto, {
        enabled: isOnce ? false : auto.enabled,
        lastStatus: 'missed',
        lastError: null,
        nextRunAt,
      }, now);
    }
    eventBus.emit({ botIds: [auto.botId], kinds: ['automations'] });
    return { automationId: auto.id, botId: auto.botId, lateMs, nextRunAt };
  }

  /** @param {any} auto @param {number} now */
  function resolveDuePlan(auto, now) {
    const staggerMs = computeCronStaggerMs(auto);
    if (staggerMs > 0 && auto.schedule && !auto.once) {
      try {
        const rawDueAt = Math.trunc(auto.nextRunAt);
        const candidateBaseDue = rawDueAt - staggerMs;
        const timezone = validateTimezone(auto.timezone);
        let baseDueAt = rawDueAt;
        if (candidateBaseDue % 60_000 === 0) {
          const check = computeNextScheduleAt(auto.schedule, {
            afterMs: candidateBaseDue - 60_000,
            timezone,
          });
          if (check === candidateBaseDue) {
            baseDueAt = candidateBaseDue;
          }
        }
        const effectiveNow = baseDueAt > now - staggerMs && rawDueAt <= now ? now : now - staggerMs;
        const plan = collectDueScheduleSlots({
          schedule: auto.schedule,
          intervalMinutes: auto.intervalMinutes,
          timezone: auto.timezone,
          dueAt: baseDueAt,
          nowMs: effectiveNow,
          anchorMs: auto.createdAt ?? baseDueAt,
          once: auto.once,
        });
        return {
          slotAt: plan.slotAt !== null ? plan.slotAt + staggerMs : null,
          coalescedCount: plan.coalescedCount,
          nextRunAt: plan.nextRunAt !== null ? plan.nextRunAt + staggerMs : null,
        };
      } catch {
        // Fall through to unstaggered fallback.
      }
    }
    try {
      return collectDueScheduleSlots({
        schedule: auto.schedule,
        intervalMinutes: auto.intervalMinutes,
        timezone: auto.timezone,
        dueAt: auto.nextRunAt,
        nowMs: now,
        anchorMs: auto.createdAt ?? auto.nextRunAt,
        once: auto.once,
      });
    } catch {
      return {
        slotAt: Math.trunc(auto.nextRunAt),
        coalescedCount: 1,
        nextRunAt: auto.once ? null : computeSafeNextRunAt({ ...auto, lastRunAt: now }, now),
      };
    }
  }

  /** @param {number} [now] */
  async function tick(now = nowFn()) {
    /** @type {any[] & { triggered?: string[], skippedMissed?: any[] }} */
    const results = [];
    /** @type {string[]} */
    const triggered = [];
    /** @type {Array<{ automationId: string, botId: string, lateMs: number, nextRunAt: number | null }>} */
    const skippedMissed = [];

    for (const auto of workStore.listAutomations({ enabledOnly: true })) {
      if (isMigratedToDshSchedule(auto) || deps.isMigratedToDshSchedule?.(auto)) continue;
      if (!auto.nextRunAt || auto.nextRunAt > now || runningIds.has(auto.id)) continue;
      const bot = botsStore.getBot(auto.botId);
      if (!bot || bot.paused) continue;
      if (db && !isBotPlacementWritable(db, bot.id).allowed) continue;

      const lateMs = now - auto.nextRunAt;
      if (missedRunGraceMs !== null && lateMs > missedRunGraceMs) {
        skippedMissed.push(skipMissedRun(auto, lateMs, now));
        continue;
      }

      const plan = resolveDuePlan(auto, now);
      if (plan.slotAt === null) continue;
      const res = await runNow(auto.id, {
        now,
        triggerKind: 'schedule',
        slotAt: plan.slotAt,
        coalescedCount: plan.coalescedCount,
        nextRunAtOverride: plan.nextRunAt,
      });
      triggered.push(auto.id);
      results.push(res);
    }
    results.triggered = triggered;
    results.skippedMissed = skippedMissed;
    return results;
  }

  /** @param {any} event */
  async function handleFolderEvent(event) {
    const auto = workStore.getAutomation(event.automationId);
    if (!auto || !auto.enabled) return { ok: false, skipped: true, reason: 'automation_inactive' };
    const bot = botsStore.getBot(auto.botId);
    if (!bot || bot.paused) return { ok: false, skipped: true, reason: 'bot_paused' };
    if (db && !isBotPlacementWritable(db, bot.id).allowed) return { ok: false, skipped: true, reason: 'bot_fenced' };
    return runNow(auto.id, {
      now: event.detectedAt ?? nowFn(),
      triggerKind: 'folder',
      triggerContext: event,
    });
  }

  /** @param {{ automationId?: string | null, botId?: string | null, webhookId?: string | null, eventId?: string | null, payload?: any, rawBody?: string | Buffer | null, contains?: string | string[] | null, slotAt?: number, now?: number }} params */
  async function triggerWebhook({
    automationId = null,
    botId = null,
    webhookId = null,
    eventId = null,
    payload = null,
    rawBody = null,
    contains = undefined,
    slotAt,
    now = nowFn(),
  }) {
    const plan = resolveWebhookDispatchPlan({
      botsStore, workStore, automationId, botId, webhookId, contains, rawBody, payload,
    });
    if (plan.webhookFiltered) {
      return { matched: 0, dispatches: [], filtered: true, reason: 'contains_mismatch' };
    }
    const dispatches = [];
    for (const auto of plan.targets) {
      dispatches.push(await runNow(auto.id, {
        now,
        triggerKind: 'webhook',
        slotAt,
        triggerContext: { webhookId, eventId, payload },
      }));
    }
    return {
      matched: plan.targets.length,
      dispatches,
      ...(plan.filteredCount > 0 ? { filteredCount: plan.filteredCount } : {}),
    };
  }

  /** @param {any} params */
  async function ingestWebhook(params) {
    return ingestWebhookEvent({ botsStore, workStore, nextUniqueSlotAt, syncSlotWatermark, bootEpoch, runNow, nowFn }, params ?? {});
  }

  /** @param {string} botId @param {string} waitId @param {number} [now] */
  function cancelWait(botId, waitId, now = nowFn()) {
    const bot = requireBot(botId);
    if (db) assertBotLeaseActive(db, bot.id);
    const wait = workStore.getAutomation(waitId);
    if (!wait || wait.botId !== bot.id) {
      throw Object.assign(new Error(`Wait not found: ${waitId}`), { code: 'not_found' });
    }
    persistAutomationState(wait, { enabled: false, nextRunAt: null, lastStatus: 'canceled' }, now);
    const cancelledWaits = [...(bot.cancelledWaits ?? []).slice(-49), { id: wait.id, name: wait.name, at: now }];
    botsStore.updateBot(bot.id, { cancelledWaits }, now);
    syncFolderWatches();
    eventBus.emit({ botIds: [bot.id], kinds: ['automations', 'bot'] });
    return { ok: true, waitId: wait.id };
  }

  /** @param {{ runId: string, automationId: string, placementEpoch?: number, leaseEpoch?: number }} params @param {number} [now] */
  async function sendRunAgain({ runId, automationId, placementEpoch = undefined, leaseEpoch = undefined }, now = nowFn()) {
    if (!runId || !automationId) {
      throw invalidArg('runId and automationId are required');
    }
    const auto = workStore.getAutomation(automationId);
    if (!auto) throw Object.assign(new Error(`Automation not found: ${automationId}`), { code: 'not_found' });
    const bot = requireBot(auto.botId);
    if (db) assertBotLeaseActive(db, bot.id, placementEpoch ?? leaseEpoch);
    const sessionId = bot.chatSessionId || `auto-${auto.id}`;
    const guard = workStore.recordRunResend(runId, sessionId, now);
    if (!guard.recorded) {
      return { ok: true, deduplicated: true, runId, sessionId: guard.sessionId };
    }
    const res = await runNow(auto.id, { now, triggerKind: 'manual' });
    return { ...res, deduplicated: false, originalRunId: runId };
  }

  function listClaims(filters = {}) {
    return typeof workStore.listAutomationClaims === 'function'
      ? workStore.listAutomationClaims(filters)
      : [];
  }

  function reconcileInterrupted(now = nowFn()) {
    return typeof workStore.markInterruptedAutomationClaims === 'function'
      ? workStore.markInterruptedAutomationClaims(now, { excludeBootEpoch: bootEpoch, excludeClaimIds: [...activeClaimIds] })
      : { count: 0, claimIds: [] };
  }

  /**
   * Recover short-window interrupted claims sequentially using `automation_claims` deduplication
   * and settle expired/orphaned claims without concurrent stampede.
   * @param {{ now?: number, recoveryWindowMs?: number, spacingMs?: number }} [options]
   */
  async function recoverInterrupted(options = {}) {
    if (closed) {
      return { rerunCount: 0, settledCount: 0, deduplicatedCount: 0, results: [], closed: true };
    }
    if (recoveryInFlight) {
      return recoveryInFlight;
    }
    const now = typeof options.now === 'number' && Number.isFinite(options.now) ? options.now : nowFn();
    const windowMs = positiveTimeoutOr(options.recoveryWindowMs, recoveryWindowMs);
    const spacingMs = typeof options.spacingMs === 'number' && Number.isFinite(options.spacingMs) && options.spacingMs >= 0
      ? Math.trunc(options.spacingMs)
      : recoverySpacingMs;
    const promise = recoverInterruptedClaims({
      now,
      windowMs,
      spacingMs,
      workStore,
      botsStore,
      runNow,
      eventBus,
      bootEpoch,
      getActiveClaimIds: () => [...activeClaimIds],
      isClosed: () => closed,
    }).finally(() => {
      if (recoveryInFlight === promise) recoveryInFlight = null;
    });
    recoveryInFlight = promise;
    return promise;
  }

  syncFolderWatches();

  if (cfg.autoRecover && startupRecovery.count > 0) {
    startupRecoveryTimer = setTimeout(() => {
      startupRecoveryTimer = null;
      if (closed) return;
      void recoverInterrupted().catch((err) => {
        reportError(err, { phase: 'startup_recovery' });
      });
    }, cfg.recoveryDelayMs);
    startupRecoveryTimer.unref?.();
  }

  /** @type {ReturnType<typeof setInterval> | null} */
  let timer = null;
  if (deps.enableScheduler !== false) {
    timer = setInterval(() => {
      tick(nowFn()).then(undefined, (err) => {
        reportError(err, { phase: 'scheduler_tick' });
      });
    }, SCHEDULER_TICK_MS);
    timer.unref?.();
  }

  function close() {
    closed = true;
    if (startupRecoveryTimer) {
      clearTimeout(startupRecoveryTimer);
      startupRecoveryTimer = null;
    }
    if (timer) clearInterval(timer);
    timer = null;
    folderWatcher?.close();
  }

  return {
    list, create, update, delete: remove, runNow, tick,
    handleFolderEvent, triggerWebhook, ingestWebhook, cancelWait, sendRunAgain,
    listClaims, reconcileInterrupted, recoverInterrupted, syncFolderWatches, close,
    getStartupRecovery: () => ({ ...startupRecovery }),
  };
}
