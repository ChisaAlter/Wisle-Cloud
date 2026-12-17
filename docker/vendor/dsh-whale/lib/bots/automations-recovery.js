/**
 * Phased launch timeouts (`prepare_session`, `deliver_prompt`, `first_packet`) and
 * short-window interrupted claim recovery helpers for `automations-service.js`.
 */
import { computeNextRunAt, resolveGroupDestination } from './automations-schedule.js';
import { matchesWebhookContains, normalizeWebhookContains } from './connectors-service.js';
import { BOT_OWNER_AUTOMATION } from './session-runtime.js';

const MAX_SUMMARY_CHARS = 8_000;

export const DEFAULT_LAUNCH_PREPARE_TIMEOUT_MS = 15_000;
export const DEFAULT_LAUNCH_DELIVER_TIMEOUT_MS = 15_000;
export const DEFAULT_LAUNCH_FIRST_PACKET_TIMEOUT_MS = 30_000;
export const DEFAULT_RECOVERY_WINDOW_MS = 15 * 60_000;

/** @param {unknown} value @param {number} fallback */
export function positiveTimeoutOr(value, fallback) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.trunc(value) : fallback;
}

/** @param {any} sessionRuntime @param {string | null} sessionId @param {() => boolean} isClosed */
export async function safeWithdrawLaunch(sessionRuntime, sessionId, isClosed) {
  if (!sessionId || isClosed()) return;
  if (typeof sessionRuntime?.cancelSession === 'function') {
    await sessionRuntime.cancelSession(sessionId).catch(() => {
      /* Best-effort session cancel after phased launch timeout. */
    });
  }
}

/** @param {{ auto: any, bot: any, sessionRuntime: any, timeoutMs: number, isClosed: () => boolean }} params */
async function prepareLaunchSession({ auto, bot, sessionRuntime, timeoutMs, isClosed }) {
  let prepareTimedOut = false;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let prepareTimer = null;
  const rawPrepare = auto.runsIn === 'new'
    ? sessionRuntime.startSideChat(bot.id, {
      title: auto.name || 'Automation',
      kind: 'automation',
      origin: 'automation',
      owner: BOT_OWNER_AUTOMATION,
    })
    : sessionRuntime.openHomeChat(bot.id);

  void Promise.resolve(rawPrepare).then((res) => {
    if (prepareTimedOut && res?.sessionId) {
      void safeWithdrawLaunch(sessionRuntime, res.sessionId, isClosed);
    }
  }).catch(() => {
    /* Late prepare rejection is ignored once phase timeout has resolved. */
  });

  let target;
  try {
    target = await Promise.race([
      rawPrepare,
      new Promise((resolve) => {
        prepareTimer = setTimeout(() => {
          prepareTimedOut = true;
          resolve({ __phaseTimeout: 'prepare_session' });
        }, timeoutMs);
        prepareTimer.unref?.();
      }),
    ]);
  } finally {
    if (prepareTimer) clearTimeout(prepareTimer);
  }

  if (target && target.__phaseTimeout) {
    return {
      ok: false,
      targetSessionId: null,
      turn: {
        ok: false,
        interrupted: true,
        timedOut: true,
        phase: 'prepare_session',
        error: 'launch_timeout:prepare_session',
        reply: '',
      },
    };
  }
  if (!target || target.ok === false || !target.sessionId) {
    return {
      ok: false,
      targetSessionId: null,
      turn: { ok: false, error: String(target?.error ?? 'session_unavailable'), reply: '' },
    };
  }
  return { ok: true, targetSessionId: String(target.sessionId), turn: null };
}

/** @param {string} eventType */
function classifyLaunchEventPhase(eventType) {
  if (eventType === 'user/message') return 'prompt_delivered';
  if (
    eventType === 'assistant/message'
    || eventType === 'assistant/delta'
    || eventType === 'assistant/chunk'
    || eventType === 'tool/call'
    || eventType === 'turn/end'
  ) {
    return 'first_packet';
  }
  return null;
}

/**
 * Run `sessionRuntime.runSingleTurn` guarded by `deliver_prompt` and `first_packet` phase timeouts.
 * @param {{
 *   auto: any,
 *   bot: any,
 *   targetSessionId: string,
 *   prompt: string,
 *   sourceKind: string,
 *   triggerKind: string,
 *   sessionRuntime: any,
 *   ctx: any,
 *   deliverTimeoutMs: number,
 *   firstPacketTimeoutMs: number,
 *   turnTimeoutMs: number,
 *   isClosed: () => boolean,
 * }} params
 */
function runTurnWithPhaseTimeouts({
  auto,
  bot,
  targetSessionId,
  prompt,
  sourceKind,
  triggerKind,
  sessionRuntime,
  ctx,
  deliverTimeoutMs,
  firstPacketTimeoutMs,
  turnTimeoutMs,
  isClosed,
}) {
  return new Promise((resolve) => {
    let settled = false;
    /** @type {'deliver_prompt' | 'first_packet' | 'streaming'} */
    let phase = 'deliver_prompt';
    /** @type {ReturnType<typeof setTimeout> | null} */
    let phaseTimer = null;
    /** @type {(() => void) | null} */
    let offEvents = null;

    const cleanup = () => {
      if (phaseTimer) {
        clearTimeout(phaseTimer);
        phaseTimer = null;
      }
      try { offEvents?.(); } catch { /* Best-effort unsubscribe. */ }
      offEvents = null;
    };

    /** @param {'deliver_prompt' | 'first_packet'} nextPhase @param {number} timeoutMs */
    const armPhaseTimeout = (nextPhase, timeoutMs) => {
      if (settled) return;
      phase = nextPhase;
      if (phaseTimer) clearTimeout(phaseTimer);
      phaseTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        void safeWithdrawLaunch(sessionRuntime, targetSessionId, isClosed);
        resolve({
          ok: false,
          interrupted: true,
          timedOut: true,
          phase: nextPhase,
          error: `launch_timeout:${nextPhase}`,
          reply: '',
        });
      }, timeoutMs);
      phaseTimer.unref?.();
    };

    const advanceLaunchPhase = (/** @type {string | null} */ next) => {
      if (settled || !next) return;
      if (next === 'prompt_delivered' || next === 'deliver_prompt') {
        if (phase === 'deliver_prompt') armPhaseTimeout('first_packet', firstPacketTimeoutMs);
        return;
      }
      if (next === 'first_packet' && phase !== 'streaming') {
        phase = 'streaming';
        if (phaseTimer) {
          clearTimeout(phaseTimer);
          phaseTimer = null;
        }
      }
    };

    if (typeof ctx?.on === 'function') {
      offEvents = ctx.on('session/event', (/** @type {any} */ session, /** @type {any} */ event) => {
        if (settled || String(session?.id ?? session ?? '') !== String(targetSessionId)) return;
        advanceLaunchPhase(classifyLaunchEventPhase(String(event?.type ?? '')));
      }, { global: true });
    }

    armPhaseTimeout('deliver_prompt', deliverTimeoutMs);

    Promise.resolve(sessionRuntime.runSingleTurn(targetSessionId, prompt, {
      timeoutMs: turnTimeoutMs,
      botId: bot.id,
      isBackground: true,
      sourceKind,
      source: { kind: sourceKind, automationId: auto.id, triggerKind },
      onLaunchPhase: advanceLaunchPhase,
    }))
      .then((res) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(res);
      })
      .catch((err) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ ok: false, error: err instanceof Error ? err.message : String(err), reply: '' });
      });
  });
}

/**
 * Execute an automation turn across session prep, prompt delivery, and first-packet launch gates.
 * @param {any} params
 */
export async function executePhasedAutomationTurn(params) {
  const {
    auto,
    bot,
    groupDest,
    prompt,
    claimId,
    triggerKind,
    sourceKind,
    groupsSvc,
    sessionRuntime,
    workStore,
    ctx,
    nowFn,
    timeouts,
    isClosed,
  } = params;

  if (auto.runsIn === 'chat' && groupDest && typeof groupsSvc?.runAutomationInGroup === 'function') {
    const groupRun = await groupsSvc.runAutomationInGroup({
      groupId: groupDest.groupId,
      threadId: groupDest.threadId,
      botId: bot.id,
      automation: auto,
      prompt,
      triggerKind,
      sourceKind,
    });
    return { targetSessionId: groupRun?.sessionId ?? null, turn: groupRun };
  }

  const prepared = await prepareLaunchSession({
    auto,
    bot,
    sessionRuntime,
    timeoutMs: timeouts.prepareTimeoutMs,
    isClosed,
  });
  if (!prepared.ok || !prepared.targetSessionId) {
    return { targetSessionId: null, turn: prepared.turn };
  }
  const targetSessionId = prepared.targetSessionId;
  if (claimId) {
    workStore.updateAutomationClaim?.(claimId, { status: 'running', sessionId: targetSessionId }, nowFn());
  }
  const turn = await runTurnWithPhaseTimeouts({
    auto,
    bot,
    targetSessionId,
    prompt,
    sourceKind,
    triggerKind,
    sessionRuntime,
    ctx,
    deliverTimeoutMs: timeouts.deliverTimeoutMs,
    firstPacketTimeoutMs: timeouts.firstPacketTimeoutMs,
    turnTimeoutMs: timeouts.turnTimeoutMs,
    isClosed,
  });
  return { targetSessionId, turn };
}

/** @param {any} claim @param {any} auto @param {any} bot @param {number} now @param {number} windowMs */
function classifyClaimForRecovery(claim, auto, bot, now, windowMs) {
  if (!auto) return 'automation_missing';
  if (!auto.enabled) return 'automation_disabled';
  if (!bot) return 'bot_missing';
  if (bot.paused) return 'bot_paused';
  const ageMs = now - (claim.claimedAt ?? claim.slotAt ?? 0);
  if (ageMs > windowMs || ageMs < 0) return 'outside_recovery_window';
  return null;
}

/** @param {any} claim */
function shouldSkipRecoveryClaim(claim) {
  const err = typeof claim.error === 'string' ? claim.error : '';
  return claim.slotAt < 0 || err.startsWith('recovered:') || err.startsWith('settled:');
}

/** @param {number} spacingMs @param {boolean} hasRerun @param {() => boolean} isClosed */
async function waitRecoverySpacing(spacingMs, hasRerun, isClosed) {
  if (!hasRerun || spacingMs <= 0) return true;
  await new Promise((resolve) => {
    const t = setTimeout(resolve, spacingMs);
    if (typeof t.unref === 'function') t.unref();
  });
  return !isClosed();
}

/** @param {any} workStore @param {any} claim @param {string} errorTag @param {number} now */
function updateRecoveryClaimError(workStore, claim, errorTag, now) {
  if (typeof workStore.updateAutomationClaim !== 'function') return;
  const finishedAt = claim.finishedAt !== undefined && claim.finishedAt !== null ? claim.finishedAt : now;
  workStore.updateAutomationClaim(claim.claimId, { error: errorTag, finishedAt }, now);
}

/** @param {any} claim @param {any} ctx */
async function processSingleRecoveryClaim(claim, ctx) {
  const { now, windowMs, spacingMs, workStore, botsStore, runNow, isClosed, hasRerun } = ctx;
  if (shouldSkipRecoveryClaim(claim)) return { kind: 'skipped' };

  const auto = typeof workStore.getAutomation === 'function' ? workStore.getAutomation(claim.automationId) : null;
  const bot = auto && typeof botsStore.getBot === 'function' ? botsStore.getBot(auto.botId) : null;
  const settleReason = classifyClaimForRecovery(claim, auto, bot, now, windowMs);
  if (settleReason) {
    updateRecoveryClaimError(workStore, claim, `settled:${settleReason}`, now);
    return { kind: 'settled' };
  }

  if (!(await waitRecoverySpacing(spacingMs, hasRerun, isClosed))) return { kind: 'closed' };

  const recoverySlotAt = -(Math.abs(Math.trunc(claim.slotAt)) + 1);
  const preserveNextRunAt = auto.nextRunAt && auto.nextRunAt > now && !auto.once ? auto.nextRunAt : undefined;
  const persistedCtx = claim.triggerContext && typeof claim.triggerContext === 'object' ? claim.triggerContext : {};
  const res = /** @type {any} */ (await runNow(auto.id, {
    now,
    triggerKind: claim.triggerKind || 'schedule',
    slotAt: recoverySlotAt,
    coalescedCount: claim.coalescedCount ?? 1,
    nextRunAtOverride: preserveNextRunAt,
    triggerContext: { ...persistedCtx, recovery: true, fromClaimId: claim.claimId, fromSlotAt: claim.slotAt },
  }));
  const recoveredId = res && res.claimId ? res.claimId : `slot_${recoverySlotAt}`;
  updateRecoveryClaimError(workStore, claim, `recovered:${recoveredId}`, now);
  return res && res.deduplicated ? { kind: 'deduplicated' } : { kind: 'rerun', result: res };
}

/**
 * Recover short-window interrupted claims sequentially using `automation_claims` deduplication
 * and settle expired/orphaned claims without concurrent stampede.
 * @param {any} params
 */
export async function recoverInterruptedClaims(params) {
  const { now, windowMs, spacingMs, workStore, botsStore, runNow, eventBus, isClosed, bootEpoch = null, getActiveClaimIds = null } = params;
  if (typeof workStore.markInterruptedAutomationClaims === 'function') {
    const excludeClaimIds = typeof getActiveClaimIds === 'function' ? getActiveClaimIds() : [];
    workStore.markInterruptedAutomationClaims(now, {
      ...(bootEpoch ? { excludeBootEpoch: bootEpoch } : {}),
      ...(excludeClaimIds.length > 0 ? { excludeClaimIds } : {}),
    });
  }
  if (typeof workStore.listAutomationClaims !== 'function') {
    return { rerunCount: 0, settledCount: 0, deduplicatedCount: 0, results: [] };
  }
  const claims = workStore.listAutomationClaims({ status: 'interrupted', limit: 200 })
    .slice()
    .sort((/** @type {any} */ a, /** @type {any} */ b) => (a.claimedAt ?? 0) - (b.claimedAt ?? 0));

  let rerunCount = 0;
  let settledCount = 0;
  let deduplicatedCount = 0;
  const results = [];

  for (const claim of claims) {
    if (isClosed()) break;
    const step = await processSingleRecoveryClaim(claim, {
      now,
      windowMs,
      spacingMs,
      workStore,
      botsStore,
      runNow,
      isClosed,
      hasRerun: rerunCount > 0,
    });
    if (step.kind === 'closed') break;
    if (step.kind === 'settled') settledCount += 1;
    else if (step.kind === 'deduplicated') deduplicatedCount += 1;
    else if (step.kind === 'rerun') {
      rerunCount += 1;
      results.push(step.result);
    }
  }

  if (rerunCount > 0 || settledCount > 0) {
    eventBus.emit({ botIds: [], kinds: ['automations'] });
  }
  return { rerunCount, settledCount, deduplicatedCount, results };
}

/** @param {any} deps */
export function resolveAutomationServiceConfig(deps) {
  return {
    missedRunGraceMs: typeof deps.missedRunGraceMs === 'number'
      && Number.isFinite(deps.missedRunGraceMs)
      && deps.missedRunGraceMs >= 0
      ? deps.missedRunGraceMs
      : null,
    timeouts: {
      prepareTimeoutMs: positiveTimeoutOr(
        deps.launchPrepareTimeoutMs ?? deps.prepareSessionTimeoutMs,
        DEFAULT_LAUNCH_PREPARE_TIMEOUT_MS,
      ),
      deliverTimeoutMs: positiveTimeoutOr(
        deps.launchDeliverTimeoutMs ?? deps.deliverPromptTimeoutMs,
        DEFAULT_LAUNCH_DELIVER_TIMEOUT_MS,
      ),
      firstPacketTimeoutMs: positiveTimeoutOr(
        deps.launchFirstPacketTimeoutMs ?? deps.firstPacketTimeoutMs,
        DEFAULT_LAUNCH_FIRST_PACKET_TIMEOUT_MS,
      ),
      turnTimeoutMs: positiveTimeoutOr(deps.turnTimeoutMs, 120_000),
    },
    recoveryWindowMs: positiveTimeoutOr(deps.recoveryWindowMs, DEFAULT_RECOVERY_WINDOW_MS),
    recoverySpacingMs: typeof deps.recoverySpacingMs === 'number' && Number.isFinite(deps.recoverySpacingMs) && deps.recoverySpacingMs >= 0
      ? Math.trunc(deps.recoverySpacingMs)
      : 0,
    recoveryDelayMs: typeof deps.recoveryDelayMs === 'number' && Number.isFinite(deps.recoveryDelayMs) && deps.recoveryDelayMs >= 0
      ? Math.trunc(deps.recoveryDelayMs)
      : 0,
    autoRecover: deps.autoRecover !== false,
  };
}

/** @param {any} triggers */
export function normalizeTriggers(triggers) {
  if (!Array.isArray(triggers)) return [];
  const out = [];
  for (const item of triggers) {
    if (!item || typeof item !== 'object') continue;
    const kind = String(item.kind ?? '').trim().toLowerCase();
    if (!kind) continue;
    const nextItem = { ...item, kind };
    if (kind === 'webhook' && item.contains !== undefined) {
      const normalizedContains = normalizeWebhookContains(item.contains);
      if (normalizedContains !== null) nextItem.contains = normalizedContains;
      else delete nextItem.contains;
    }
    out.push(nextItem);
  }
  return out;
}

/** @param {any} budgetGuard @param {{ botId: string, automation: any, triggerKind: string, now: number }} ctx */
export async function evaluateBudgetGuard(budgetGuard, ctx) {
  if (!budgetGuard) return { allowed: true };
  let res;
  if (typeof budgetGuard === 'function') {
    res = await budgetGuard(ctx);
  } else if (typeof budgetGuard.checkAutomationBudget === 'function') {
    res = await budgetGuard.checkAutomationBudget(ctx);
  } else if (typeof budgetGuard.evaluateDispatch === 'function') {
    res = await budgetGuard.evaluateDispatch({
      botId: ctx.botId,
      sourceKind: 'automation',
      automationId: ctx.automation.id,
      triggerKind: ctx.triggerKind,
      now: ctx.now,
    });
  } else {
    return { allowed: true };
  }
  if (!res || res.allowed !== false) return { allowed: true };
  return {
    allowed: false,
    reason: String(res.reason ?? (res.offPeakDeferred ? 'off_peak_only' : 'budget_exceeded')),
    deferUntilMs: Number.isFinite(res.deferUntilMs) ? Math.trunc(res.deferUntilMs) : null,
    offPeakDeferred: Boolean(res.offPeakDeferred),
  };
}

/** @param {any} auto @param {{ triggerKind: string, coalescedCount: number, triggerContext?: any }} meta */
export function buildAutomationPrompt(auto, meta) {
  const header = meta.triggerKind === 'manual' && !meta.triggerContext && meta.coalescedCount <= 1
    ? `[Wisle: Automation "${auto.name}"]`
    : `[Wisle: Automation "${auto.name}" (${meta.triggerKind})]`;
  const lines = [header];
  if (meta.coalescedCount > 1) {
    lines.push(`[Coalesced ${meta.coalescedCount} missed scheduled slots into this single run.]`);
  }
  if (meta.triggerKind === 'folder' && meta.triggerContext) {
    const paths = Array.isArray(meta.triggerContext.changedPaths)
      ? meta.triggerContext.changedPaths.slice(0, 20).join(', ')
      : '';
    lines.push(`<folder_trigger untrusted="true" path="${String(meta.triggerContext.watchPath ?? '')}">${paths}</folder_trigger>`);
  } else if (meta.triggerKind === 'webhook' && meta.triggerContext) {
    const preview = typeof meta.triggerContext.payload === 'string'
      ? meta.triggerContext.payload.slice(0, 2000)
      : JSON.stringify(meta.triggerContext.payload ?? {}).slice(0, 2000);
    lines.push(`<webhook_trigger untrusted="true" webhookId="${String(meta.triggerContext.webhookId ?? '')}" eventId="${String(meta.triggerContext.eventId ?? '')}">${preview}</webhook_trigger>`);
  }
  lines.push(auto.prompt);
  return lines.join('\n');
}

/** @param {Record<string, any>} nextPatch */
function hasScheduleFieldChanges(nextPatch) {
  return (
    nextPatch.schedule !== undefined
    || nextPatch.rrule !== undefined
    || nextPatch.timezone !== undefined
    || nextPatch.intervalMinutes !== undefined
    || nextPatch.once !== undefined
  );
}

/** @param {any} merged @param {Record<string, any>} nextPatch @param {number} now */
export function resolveUpdatedNextRunAt(merged, nextPatch, now) {
  if (merged.enabled === false) return null;
  if (nextPatch.nextRunAt !== undefined) return nextPatch.nextRunAt;
  if (hasScheduleFieldChanges(nextPatch) || (nextPatch.enabled === true && !merged.nextRunAt)) {
    return computeNextRunAt(merged, now);
  }
  return merged.nextRunAt;
}

/** @param {any} botsStore @param {string | null} botId @param {string | null} webhookId */
export function findWebhookRuleMeta(botsStore, botId, webhookId) {
  if (!webhookId) return null;
  if (botId) {
    const bot = botsStore.getBot?.(botId);
    const list = Array.isArray(bot?.connectors?.webhooks) ? bot.connectors.webhooks : [];
    return list.find((/** @type {any} */ w) => w.id === webhookId) ?? null;
  }
  for (const bot of botsStore.listBots?.() ?? []) {
    const list = Array.isArray(bot?.connectors?.webhooks) ? bot.connectors.webhooks : [];
    const found = list.find((/** @type {any} */ w) => w.id === webhookId);
    if (found) return found;
  }
  return null;
}

/** @param {any} auto @param {string | null} webhookId @param {any} rawBody @param {any} payload */
export function automationMatchesWebhookContains(auto, webhookId, rawBody, payload) {
  const triggers = Array.isArray(auto?.triggers) ? auto.triggers : [];
  const matchingWebhookTriggers = triggers.filter((/** @type {any} */ t) => (
    t.kind === 'webhook' && (!t.webhookId || !webhookId || t.webhookId === webhookId)
  ));
  if (matchingWebhookTriggers.length === 0) return true;
  return matchingWebhookTriggers.some((/** @type {any} */ t) => (
    !t.contains || matchesWebhookContains({ contains: t.contains, rawBody, payload })
  ));
}

/** @param {any} resultsTo */
function parseResultsTo(resultsTo) {
  if (!resultsTo || resultsTo === 'chat' || resultsTo === 'home') {
    return { kind: resultsTo === 'home' ? 'home' : 'chat' };
  }
  if (typeof resultsTo === 'string') {
    if (resultsTo === 'item' || resultsTo === 'pet' || resultsTo === 'im') return { kind: resultsTo };
    if (resultsTo.startsWith('im:')) return { kind: 'im', channel: resultsTo.slice(3).trim() };
    return { kind: 'chat' };
  }
  if (typeof resultsTo === 'object') {
    return { kind: String(resultsTo.kind ?? 'chat').toLowerCase(), ...resultsTo };
  }
  return { kind: 'chat' };
}

/** @param {any} sessionRuntime @param {{ auto: any, bot: any, sourceSessionId: string | null, deliveryPrompt: string }} args */
async function deliverResultToHomeChat(sessionRuntime, { auto, bot, sourceSessionId, deliveryPrompt }) {
  const home = await sessionRuntime.openHomeChat(bot.id);
  if (!home || home.ok === false || !home.sessionId || home.sessionId === sourceSessionId) return null;
  if (typeof sessionRuntime.deliverAutomationResult === 'function') {
    await sessionRuntime.deliverAutomationResult(home.sessionId, deliveryPrompt, {
      botId: bot.id, automationId: auto.id, automationName: auto.name,
    });
  } else {
    await sessionRuntime.runSingleTurn(home.sessionId, deliveryPrompt, {
      timeoutMs: 60_000, botId: bot.id, isBackground: true, origin: 'automation-result',
      sourceKind: 'dsh-bots:automation', source: { kind: 'dsh-bots:automation', automationId: auto.id, phase: 'deliver-result' },
    });
  }
  return { kind: 'chat', sessionId: home.sessionId };
}

/** @param {{ sessionRuntime: any, groupsSvc: any, auto: any, bot: any, sourceSessionId: string | null, cleanReply: string }} args */
async function deliverAutomationResult({ sessionRuntime, groupsSvc, auto, bot, sourceSessionId, cleanReply }) {
  if (!cleanReply) return null;
  const summary = cleanReply.length > MAX_SUMMARY_CHARS ? `${cleanReply.slice(0, MAX_SUMMARY_CHARS)}…` : cleanReply;
  const deliveryPrompt = `[Wisle: Automation "${auto.name}" result]\n${summary}`;
  const groupDest = resolveGroupDestination(auto);
  if (groupDest) {
    if (groupsSvc && typeof groupsSvc.postAutomationResult === 'function') {
      const res = await groupsSvc.postAutomationResult({
        groupId: groupDest.groupId, threadId: groupDest.threadId, botId: bot.id, automation: auto, text: summary,
      });
      return { kind: 'group', groupId: groupDest.groupId, threadId: groupDest.threadId, messageId: res?.message?.id ?? null };
    }
    if (groupsSvc && typeof groupsSvc.send === 'function') {
      const res = await groupsSvc.send({
        groupId: groupDest.groupId, threadId: groupDest.threadId, text: deliveryPrompt, authorName: bot.name,
      });
      return { kind: 'group', groupId: groupDest.groupId, threadId: groupDest.threadId, messageId: res?.message?.id ?? null };
    }
    return null;
  }
  const target = parseResultsTo(auto.resultsTo);
  if (target.kind === 'chat' || target.kind === 'home') {
    return deliverResultToHomeChat(sessionRuntime, { auto, bot, sourceSessionId, deliveryPrompt });
  }
  return null;
}

/** @param {any} auto @param {any} bot @param {any} target */
function buildAutomationNotifyGateOpts(auto, bot, target) {
  const urgency = target.urgency ?? auto.urgency ?? 'normal';
  const kind = target.eventKind ?? auto.kind ?? 'automation';
  return {
    botId: bot.id,
    bot,
    category: 'taskComplete',
    kind,
    urgency,
    requiresApproval: auto.requiresApproval === true || target.requiresApproval === true,
    ...(auto.securityApproval === true || target.securityApproval === true ? { securityApproval: true } : {}),
    ...(auto.needsOwnerDecision === true || target.needsOwnerDecision === true ? { needsOwnerDecision: true } : {}),
    ...(target.forceExternal !== undefined ? { forceExternal: target.forceExternal } : {}),
  };
}

/** @param {any} deps @param {any} eventBus @param {any} gateOpts @param {string} cleanReply */
function routePetOutcome(deps, eventBus, gateOpts, cleanReply) {
  if (typeof eventBus?.shouldSuppressDesktopNotification === 'function'
    && eventBus.shouldSuppressDesktopNotification(gateOpts)) {
    return { deliveredTo: null, routed: { routed: false, kind: 'pet', suppressed: true, reason: 'bot_muted' } };
  }
  const notify = deps.notifyPet ?? deps.legacyCompat?.notifyPet;
  if (typeof notify === 'function') {
    notify('say', cleanReply.slice(0, 240));
    return { deliveredTo: { kind: 'pet' }, routed: { routed: true, kind: 'pet' } };
  }
  return { deliveredTo: null, routed: { routed: false, kind: 'pet', reason: 'pet_notifier_unavailable' } };
}

/** @param {any} deps @param {any} eventBus @param {any} gateOpts @param {{ bot: any, target: any, sessionId: string, cleanReply: string }} ctx */
async function routeImOutcome(deps, eventBus, gateOpts, { bot, target, sessionId, cleanReply }) {
  if (typeof eventBus?.shouldSuppressExternalPush === 'function'
    && eventBus.shouldSuppressExternalPush(gateOpts)) {
    return { deliveredTo: null, routed: { routed: false, kind: 'im', delivered: false, suppressed: true, reason: 'bot_muted' } };
  }
  const sendFn = deps.imOutboundBridge?.sendText ?? deps.imOutboundBridge?.deliver;
  if (typeof sendFn !== 'function') {
    return { deliveredTo: null, routed: { routed: false, kind: 'im', delivered: false, reason: 'im_bridge_unavailable' } };
  }
  const delivery = await sendFn({
    botId: bot.id,
    sessionId,
    channel: target.channel ?? null,
    accountId: target.accountId ?? null,
    chatId: target.chatId ?? null,
    text: cleanReply,
  });
  const ok = Boolean(delivery?.ok || delivery?.delivered);
  const routed = { routed: ok, kind: 'im', delivered: ok, reason: delivery?.error ?? delivery?.reason ?? null };
  return { deliveredTo: ok ? { kind: 'im', channel: target.channel ?? null } : null, routed };
}

/** @param {any} deps @param {{ bot: any, auto: any, target: any, sessionId: string, cleanReply: string }} ctx */
function routeItemOutcome(deps, { bot, auto, target, sessionId, cleanReply }) {
  if (!deps.itemsStore) {
    return { deliveredTo: null, routed: { routed: false, kind: 'item', reason: 'items_store_unavailable' } };
  }
  const created = deps.itemsStore.add({
    ownerBotId: bot.id,
    chatId: sessionId,
    source: { kind: 'automation', title: auto.name },
    title: String(target.title ?? auto.name ?? 'Automation result').slice(0, 200),
    description: cleanReply.slice(0, 4000),
    status: target.status || 'needs_you',
  }, { kind: 'bot', botId: bot.id, chatId: sessionId });
  deps.eventBus.emit({ botIds: [bot.id], kinds: ['items'] });
  return {
    deliveredTo: { kind: 'item', itemUid: created.item.uid },
    routed: { routed: true, kind: 'item', itemUid: created.item.uid },
  };
}

/**
 * Route an automation run outcome (`group`, `pet`, `item`, `im`, or `chat`/`home`),
 * enforcing Bot mute gates (`shouldSuppressDesktopNotification` / `shouldSuppressExternalPush`)
 * while letting critical/approval items pass.
 * @param {any} params
 */
export async function routeAutomationOutcome(params) {
  const { deps, groupsSvc, sessionRuntime, eventBus, auto, bot, targetSessionId, groupDest, ok, quiet, cleanReply } = params;
  if (!ok) return { routed: { routed: false, kind: 'failed' }, deliveredTo: null };
  if (quiet || !cleanReply) return { routed: { routed: false, kind: quiet ? 'quiet' : 'chat' }, deliveredTo: null };
  if (groupDest) {
    const deliveredTo = await deliverAutomationResult({ sessionRuntime, groupsSvc, auto, bot, sourceSessionId: targetSessionId, cleanReply }).catch(() => null);
    return { deliveredTo, routed: { routed: Boolean(deliveredTo), kind: 'group' } };
  }
  const target = parseResultsTo(auto.resultsTo);
  const gateOpts = buildAutomationNotifyGateOpts(auto, bot, target);
  if (target.kind === 'pet') return routePetOutcome(deps, eventBus, gateOpts, cleanReply);
  if (target.kind === 'item') return routeItemOutcome(deps, { bot, auto, target, sessionId: targetSessionId, cleanReply });
  if (target.kind === 'im') return routeImOutcome(deps, eventBus, gateOpts, { bot, target, sessionId: targetSessionId, cleanReply });
  if (auto.runsIn === 'new' && (target.kind === 'chat' || target.kind === 'home')) {
    const deliveredTo = await deliverAutomationResult({ sessionRuntime, groupsSvc: null, auto, bot, sourceSessionId: targetSessionId, cleanReply }).catch(() => null);
    return { deliveredTo, routed: { routed: Boolean(deliveredTo), kind: target.kind } };
  }
  return { deliveredTo: null, routed: { routed: true, kind: target.kind } };
}
