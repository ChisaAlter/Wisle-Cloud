/**
 * Bounded DAG step execution, 3-state lock/block handling, and crash/unlock
 * resumption (`resumeExecutingPlan` + `resumePlanningPhase`) for Coordinator
 * Plan-Gate runs (extracted from `groups-plan-gate.js`).
 */
import { buildQuotedRoomHistory } from '../../src/shared/index.js';
import { isStoppedAt } from './groups-store.js';
import { DEAD_TURN_STATUSES, memberSessionKey, parsePendingContext } from './groups-handoff.js';
import {
  TERMINAL_STEP_STATUSES,
  buildStepExecutionSpec,
  mapExecutionOutputToStepResult,
  projectWorkerTurn,
  isPersistedOutcomeSucceeded,
  runDagBounded,
  stepRequiresVerificationEvidence,
  stepUsesExecutionEngine,
} from './groups-plan-spec.js';
import { resolveBoundWorkspaceContext } from './service-projects.js';

export { runDagBounded };

/** @param {any} plan @param {any} outcome */
function formatStepResultFromOutcome(plan, outcome) {
  return {
    botId: plan.bot?.id ?? plan.botId,
    status: outcome.status,
    reply: outcome.reply ?? '',
    error: outcome.error ?? null,
    stepId: plan.stepId,
    botName: plan.bot?.name ?? plan.botName ?? plan.botId,
  };
}

/** @param {any} msg @param {any} step */
function resolvePersistedStepOutcome(msg, step) {
  const turn = (msg?.turns ?? []).find((/** @type {any} */ t) => t.operationId === step.operationId);
  if (TERMINAL_STEP_STATUSES.has(step.status)) {
    return {
      terminal: true, status: step.status, verifyStatus: step.verifyStatus ?? null,
      reply: step.reply ?? turn?.reply ?? null, error: step.error ?? turn?.error ?? null,
    };
  }
  if (turn && TERMINAL_STEP_STATUSES.has(turn.status)) {
    return {
      terminal: true, status: turn.status, verifyStatus: step.verifyStatus ?? null,
      reply: turn.reply ?? null, error: turn.error ?? null,
    };
  }
  return { terminal: false, status: step.status ?? 'pending', verifyStatus: null, reply: null, error: null };
}

/** @param {{ group: any, plan: any, planText: string, images?: any[], formatImageLines: (images: any[]) => string, maxPlanDepth: number }} input */
function buildPlanStepPrompt({ group, plan, planText, images = [], formatImageLines, maxPlanDepth }) {
  const imgLine = formatImageLines(images);
  return [
    `[Wisle: Group "${group.name}" · Coordinator Plan Step ${plan.stepId} (depth ${plan.depth}/${maxPlanDepth})]`,
    plan.quotedHistory ?? '',
    '',
    `Coordinator plan:\n${planText ?? ''}`,
    '',
    `Your assigned task:\n${plan.task}`,
    ...(imgLine ? [imgLine] : []),
  ].join('\n');
}

/** @param {any} deps */
export function createPlanExecutionRunner(deps) {
  const {
    ctx: hostCtx = null,
    dshHome = '',
    groupsStore,
    botsStore,
    eventBus,
    executionEngine = null,
    activePlanExecutions,
    admissionOpen,
    findGroupMessage,
    ensureMemberSession,
    driveMemberReply,
    driveCoordinatorPhase1,
    finalizeCoordinatorPhase1,
    formatImageLines,
    cleanStr,
    buildPlanStepKey,
    buildPlanStepOperationId,
    buildPlanSummaryOperationId,
    planExecutionKey,
    MAX_PLAN_CONCURRENCY,
    MAX_PLAN_DEPTH,
  } = deps;

  /**
   * Conditional plan step write keyed by `(messageId, planRevision, operationId, attemptEpoch)`.
   * Rejects callbacks from stale revisions or older attempt epochs without overwriting newer plans.
   * @param {{ messageId: string, planRevision: number, operationId: string, stepId: string, attemptEpoch?: number, result: any }} input
   */
  function recordPlanStepResult(input) {
    const { messageId, planRevision, operationId, stepId, attemptEpoch = 1, result: res } = input;
    const verifyStatus = res?.verifyStatus ?? null;
    const verifyExitCode = typeof res?.verifyExitCode === 'number'
      ? res.verifyExitCode
      : (typeof res?.verify?.exitCode === 'number' ? res.verify.exitCode : null);
    let applied = false;
    let reason = 'not_found';
    groupsStore.updateMessage(messageId, (/** @type {any} */ msg) => {
      if (!msg?.planGate) { reason = 'missing_plan_gate'; return msg; }
      if (planRevision !== undefined && planRevision !== null && msg.planGate.planRevision !== planRevision) {
        reason = 'stale_plan_revision';
        return msg;
      }
      const steps = Array.isArray(msg.planGate.steps) ? msg.planGate.steps : [];
      const nextSteps = steps.map((/** @type {any} */ s) => {
        const matches = operationId ? (s.operationId === operationId) : (s.stepId === stepId);
        if (!matches) return s;
        if (Number.isInteger(s.attemptEpoch) && attemptEpoch < s.attemptEpoch) {
          reason = 'stale_attempt_epoch';
          return s;
        }
        applied = true;
        reason = 'applied';
        return {
          ...s,
          attemptEpoch,
          status: res.status ?? 'succeeded',
          ...(verifyStatus !== null ? { verifyStatus } : {}),
          ...(verifyExitCode !== null ? { verifyExitCode } : {}),
          ...(res.executionId ? { executionId: res.executionId, dispatchId: res.dispatchId } : {}),
          ...(res.receipt ? { receipt: res.receipt } : {}),
          reply: res.reply ?? null,
          error: res.error ?? null,
          updatedAt: Date.now(),
        };
      });
      if (!applied) return msg;
      const turns = (msg.turns ?? []).map((/** @type {any} */ turn) => (
        turn.operationId === operationId && DEAD_TURN_STATUSES.has(turn.status) ? projectWorkerTurn(turn, res) : turn
      ));
      return { ...msg, turns, planGate: { ...msg.planGate, steps: nextSteps } };
    });
    return { applied, reason };
  }

  /** @param {string} messageId @param {'stopped' | 'failed'} status @param {string | null} error */
  function markPlanGateTerminated(messageId, status, error = null) {
    const finishedAt = Date.now();
    groupsStore.updateMessage(messageId, (/** @type {any} */ msg) => {
      if (!msg.planGate) return msg;
      const nextTurns = (msg.turns ?? []).map((/** @type {any} */ t) => {
        if (!DEAD_TURN_STATUSES.has(t.status)) return t;
        const startedAt = Number.isFinite(t.startedAt) ? t.startedAt : finishedAt;
        return { ...t, status: status === 'stopped' ? 'stopped' : 'error', error: error ?? t.error ?? null, startedAt, finishedAt, durationMs: Math.max(0, finishedAt - startedAt) };
      });
      const nextSteps = (msg.planGate.steps ?? []).map((/** @type {any} */ s) => (
        TERMINAL_STEP_STATUSES.has(s.status)
          ? s
          : { ...s, status: status === 'stopped' ? 'stopped' : 'error', error: error ?? s.error ?? null }
      ));
      return {
        ...msg,
        turns: nextTurns,
        planGate: {
          ...msg.planGate,
          status,
          error: error ?? msg.planGate.error ?? null,
          updatedAt: finishedAt,
          completedAt: msg.planGate.completedAt ?? finishedAt,
          steps: nextSteps,
        },
      };
    });
  }

  /** @param {string} groupId @param {string} threadId @param {string} messageId @param {Array<any>} claimedSteps */
  async function prepareApprovedStepPlans(groupId, threadId, messageId, claimedSteps) {
    const historyBefore = groupsStore.readMessages(groupId, { threadId, limit: 40 }).messages;
    const stepPlans = [];
    for (const step of claimedSteps) {
      const bot = botsStore.getBot(step.botId);
      if (!bot || bot.paused) {
        stepPlans.push({ ...step, bot: bot ?? null, sessionId: step.sessionId ?? null, quotedHistory: null });
        continue;
      }
      const sessionId = step.sessionId || await ensureMemberSession(groupsStore.getGroup(groupId), bot, threadId);
      const quotedHistory = buildQuotedRoomHistory(historyBefore, null, { botId: bot.id, sessionId });
      stepPlans.push({ ...step, bot, sessionId, quotedHistory });
    }
    const hydrated = stepPlans.filter((p) => p.sessionId);
    if (hydrated.length > 0) {
      const sessionByOp = new Map(hydrated.map((p) => [p.operationId, p.sessionId]));
      groupsStore.updateMessage(messageId, (/** @type {any} */ msg) => ({
        ...msg,
        turns: (msg.turns ?? []).map((/** @type {any} */ t) => (
          sessionByOp.has(t.operationId) ? { ...t, sessionId: sessionByOp.get(t.operationId) } : t
        )),
      }));
      for (const p of hydrated) {
        const existingPending = groupsStore.getPending(p.operationId);
        if (existingPending) {
          groupsStore.enqueuePending(p.operationId, groupId, {
            ...existingPending.context,
            sessionId: p.sessionId,
            quotedHistory: p.quotedHistory,
          });
        }
      }
    }
    return stepPlans;
  }

  /** @param {{ group: any, message: any, threadId: string, coordinatorBot: any, planRevision: number, results: Array<any> }} input */
  async function runCoordinatorSummary({ group, message, threadId, coordinatorBot, planRevision, results }) {
    const summaryOpId = buildPlanSummaryOperationId(group.id, message.id, planRevision);
    const coordSessionId = await ensureMemberSession(groupsStore.getGroup(group.id), coordinatorBot, threadId);
    groupsStore.updateMessage(message.id, (/** @type {any} */ msg) => {
      const existingTurns = Array.isArray(msg.turns) ? msg.turns : [];
      const hasSummaryTurn = existingTurns.some((/** @type {any} */ t) => t.operationId === summaryOpId);
      const nextTurns = hasSummaryTurn
        ? existingTurns.map((/** @type {any} */ t) => (
          t.operationId === summaryOpId ? { ...t, sessionId: coordSessionId, status: DEAD_TURN_STATUSES.has(t.status) ? t.status : 'running' } : t
        ))
        : [...existingTurns, {
          operationId: summaryOpId, botId: coordinatorBot.id, botName: coordinatorBot.name,
          sessionId: coordSessionId, phase: 'summary', planRevision, status: 'running', reply: null,
        }];
      return { ...msg, turns: nextTurns };
    });
    groupsStore.registerOperation?.(summaryOpId, message.id);
    groupsStore.enqueuePendingOnce?.(summaryOpId, group.id, {
      messageId: message.id,
      rootRequestId: message.rootRequestId || message.id,
      rootSequence: message.sequence,
      botId: coordinatorBot.id,
      sessionId: coordSessionId,
      threadId,
      phase: 'summary',
      planRevision,
    });
    const memberReport = results.map((/** @type {any} */ r) => `- [${r.stepId}] ${r.botName} (${r.status}): ${r.reply || r.error || '(no output)'}`).join('\n');
    const summaryPrompt = [
      `[Wisle: Group "${group.name}" · Coordinator Phase 2 Summary]`,
      `Original request: ${message.text}`, '', 'Member execution results:', memberReport, '',
      'Provide a concise final summary for the owner.',
    ].join('\n');
    return driveMemberReply({
      groupId: group.id, threadId, ownerMessage: message, bot: coordinatorBot,
      sessionId: coordSessionId, operationId: summaryOpId, quotedHistory: '', customPrompt: summaryPrompt, enableHandoff: false,
    });
  }

  /** @param {any} message @param {any} gate @param {any} stepPlans */
  function partitionCompletedSteps(message, gate, stepPlans) {
    const results = [];
    const completedIds = new Set();
    const blockedIds = new Set();
    /** @type {Map<string, string>} */
    const blockedReasons = new Map();
    const remainingPlans = [];
    for (const plan of stepPlans) {
      const persisted = (gate.steps ?? []).find((/** @type {any} */ s) => s.stepId === plan.stepId) ?? plan;
      const outcome = resolvePersistedStepOutcome(message, persisted);
      if (outcome.terminal) {
        if (isPersistedOutcomeSucceeded(plan, outcome)) {
          completedIds.add(plan.stepId);
        } else {
          blockedIds.add(plan.stepId);
          blockedReasons.set(plan.stepId, outcome.status === 'stopped' ? 'upstream_stopped' : 'upstream_failed');
        }
        results.push(formatStepResultFromOutcome(plan, outcome));
        groupsStore.deletePending(plan.operationId);
      } else {
        remainingPlans.push(plan);
      }
    }
    return { results, completedIds, blockedIds, blockedReasons, remainingPlans };
  }

  /** @param {any} latestGroup @param {string} targetBotId */
  function resolveLiveStepBot(latestGroup, targetBotId) {
    const liveBot = botsStore.getBot(targetBotId);
    if (!liveBot) return { ok: false, reason: 'bot_not_found' };
    if (liveBot.paused) return { ok: false, reason: 'bot_paused' };
    if (!(latestGroup.botIds ?? []).includes(liveBot.id)) return { ok: false, reason: 'bot_removed' };
    return { ok: true, bot: liveBot };
  }

  /** @param {any} plan @param {any} liveBot */
  function resolveStepExecutionCwd(plan, liveBot) {
    if (plan.cwd) return plan.cwd;
    const bound = resolveBoundWorkspaceContext({ ctx: hostCtx, dshHome }, liveBot);
    return bound && !bound.needsRebind && bound.path ? bound.path : null;
  }

  /** @param {any} ctx @param {any} plan @param {any} liveBot @param {number} attemptEpoch @param {any[]} results @param {any} stepRes */
  function commitPlanStepOutcome(ctx, plan, liveBot, attemptEpoch, results, stepRes) {
    results.push({ ...stepRes, stepId: plan.stepId, botName: liveBot.name });
    recordPlanStepResult({
      messageId: ctx.messageId, planRevision: ctx.planRevision,
      operationId: plan.operationId, stepId: plan.stepId, attemptEpoch, result: stepRes,
    });
    groupsStore.deletePending(plan.operationId);
  }

  /** @param {any} ctx @param {any} plan @param {any} liveBot @param {string} sessionId @param {string} stepPrompt @param {number} attemptEpoch @param {any[]} results */
  async function executeStepViaEngine(ctx, plan, liveBot, sessionId, stepPrompt, attemptEpoch, results) {
    const resolvedCwd = resolveStepExecutionCwd(plan, liveBot);
    if (!resolvedCwd) {
      commitPlanStepOutcome(ctx, plan, liveBot, attemptEpoch, results, { botId: liveBot.id, status: 'failed', reply: '', error: 'workspace_needs_rebind' });
      return { status: 'failed', blocked: true, reason: 'workspace_needs_rebind' };
    }
    try {
      const spec = buildStepExecutionSpec(plan, liveBot, sessionId, resolvedCwd, stepPrompt, attemptEpoch);
      const execOut = await executionEngine.submitExecution(spec, { allowCustomVerifyCmd: Boolean(plan.verifyCmd), awaitCompletion: true });
      const stepRes = mapExecutionOutputToStepResult(execOut, liveBot);
      commitPlanStepOutcome(ctx, plan, liveBot, attemptEpoch, results, stepRes);
      const requiresVerify = stepRequiresVerificationEvidence(plan);
      const evidenceSatisfied = Boolean(stepRes.passed && (!requiresVerify || stepRes.verifyStatus === 'passed'));
      return { status: stepRes.status, verifyStatus: stepRes.verifyStatus, evidenceSatisfied, reason: stepRes.error ?? undefined };
    } catch (err) {
      const msg = String(/** @type {any} */ (err)?.message ?? err);
      const failed = plan.dispatchId && executionEngine.getExecutionByDispatch?.(plan.dispatchId);
      const stepRes = failed?.receipt && failed.botId === liveBot.id
        ? mapExecutionOutputToStepResult(failed, liveBot)
        : { botId: liveBot.id, status: 'failed', reply: '', error: msg };
      commitPlanStepOutcome(ctx, plan, liveBot, attemptEpoch, results, stepRes);
      return { status: 'failed', evidenceSatisfied: false, reason: msg };
    }
  }

  /** @param {any} plan @param {any} existingOutcome @param {any[]} results */
  function finishFromPersistedOutcome(plan, existingOutcome, results) {
    results.push(formatStepResultFromOutcome(plan, existingOutcome));
    groupsStore.deletePending(plan.operationId);
    if (isPersistedOutcomeSucceeded(plan, existingOutcome)) {
      return { status: 'succeeded', verifyStatus: existingOutcome.verifyStatus, evidenceSatisfied: true };
    }
    return {
      status: existingOutcome.status,
      evidenceSatisfied: false,
      reason: existingOutcome.status === 'stopped' ? 'upstream_stopped' : 'upstream_failed',
    };
  }

  /** @param {any} res @param {any} plan */
  function normalizeDirectReplyStepOutcome(res, plan) {
    const normalizedStatus = res.stopped || res.status === 'stopped'
      ? 'stopped'
      : (res.status === 'error' || res.status === 'failed' ? 'failed' : 'succeeded');
    const reason = normalizedStatus === 'succeeded'
      ? undefined
      : (res.error || (normalizedStatus === 'stopped' ? 'upstream_stopped' : 'upstream_failed'));
    return {
      stepRes: { ...res, status: normalizedStatus },
      dagOutcome: { status: normalizedStatus, evidenceSatisfied: normalizedStatus === 'succeeded' && !stepRequiresVerificationEvidence(plan), reason },
    };
  }

  /** @param {any} ctx @param {any} plan @param {any} liveBot @param {any} latestGroup */
  async function prepareStepPromptContext(ctx, plan, liveBot, latestGroup) {
    const sessionId = plan.sessionId || await ensureMemberSession(latestGroup, liveBot, ctx.threadId);
    const quotedHistory = plan.quotedHistory
      ?? buildQuotedRoomHistory(groupsStore.readMessages(ctx.groupId, { threadId: ctx.threadId, limit: 40 }).messages, null, { botId: liveBot.id, sessionId });
    const stepPrompt = buildPlanStepPrompt({
      group: ctx.group, plan: { ...plan, quotedHistory }, planText: ctx.gate.planText ?? '',
      images: ctx.message.images, formatImageLines, maxPlanDepth: MAX_PLAN_DEPTH,
    });
    return { sessionId, quotedHistory, stepPrompt };
  }

  /** @param {any} ctx @param {any} plan @param {any} results */
  async function executeSinglePlanStep(ctx, plan, results) {
    const attemptEpoch = Number.isInteger(plan.attemptEpoch) && plan.attemptEpoch > 0 ? plan.attemptEpoch : 1;
    const latestMsg = findGroupMessage(ctx.groupId, ctx.messageId, ctx.threadId).message;
    const latestStep = (latestMsg.planGate?.steps ?? []).find((/** @type {any} */ s) => s.stepId === plan.stepId) ?? plan;
    const existingOutcome = resolvePersistedStepOutcome(latestMsg, latestStep);
    if (existingOutcome.terminal) return finishFromPersistedOutcome(plan, existingOutcome, results);

    const latestGroup = groupsStore.getGroup(ctx.groupId);
    const targetBotId = plan.botId ?? plan.bot?.id;
    if (!latestGroup || isStoppedAt(latestGroup, targetBotId, ctx.message.sequence)) {
      const botStub = { id: targetBotId, name: plan.bot?.name ?? plan.botName ?? targetBotId };
      commitPlanStepOutcome(ctx, plan, botStub, attemptEpoch, results, { botId: targetBotId, status: 'stopped', stopped: true, reply: '', error: null });
      return { status: 'stopped', evidenceSatisfied: false, reason: 'upstream_stopped' };
    }
    const botCheck = resolveLiveStepBot(latestGroup, targetBotId);
    if (!botCheck.ok) return { blocked: true, reason: botCheck.reason };
    const liveBot = botCheck.bot;

    const { sessionId, quotedHistory, stepPrompt } = await prepareStepPromptContext(ctx, plan, liveBot, latestGroup);
    if (stepUsesExecutionEngine(plan) && typeof executionEngine?.submitExecution === 'function') {
      return executeStepViaEngine(ctx, plan, liveBot, sessionId, stepPrompt, attemptEpoch, results);
    }
    const res = await driveMemberReply({
      groupId: ctx.groupId, threadId: ctx.threadId, ownerMessage: ctx.message, bot: liveBot, sessionId,
      operationId: plan.operationId, quotedHistory, customPrompt: stepPrompt, enableHandoff: false,
    });
    const { stepRes, dagOutcome } = normalizeDirectReplyStepOutcome(res, plan);
    results.push({ ...stepRes, stepId: plan.stepId, botName: liveBot.name });
    recordPlanStepResult({ messageId: ctx.messageId, planRevision: ctx.planRevision, operationId: plan.operationId, stepId: plan.stepId, attemptEpoch, result: stepRes });
    return dagOutcome;
  }

  /** @param {any} params */
  async function runOrDeferSummary({ group, message, groupId, messageId, threadId, coordinatorBot, planRevision, results }) {
    const summaryOpId = buildPlanSummaryOperationId(groupId, messageId, planRevision);
    const beforeSummaryMsg = findGroupMessage(groupId, messageId, threadId).message;
    const existingTurn = (beforeSummaryMsg.turns ?? []).find((/** @type {any} */ t) => t.operationId === summaryOpId);
    if (existingTurn && TERMINAL_STEP_STATUSES.has(existingTurn.status)) {
      groupsStore.deletePending(summaryOpId);
      return {
        deferred: false,
        summaryRes: {
          status: existingTurn.status,
          stopped: existingTurn.status === 'stopped',
          reply: existingTurn.reply ?? '',
          error: existingTurn.error ?? null,
        },
      };
    }
    const latestGroup = groupsStore.getGroup(groupId);
    const liveCoord = botsStore.getBot(coordinatorBot.id);
    if (!latestGroup || isStoppedAt(latestGroup, '*', message.sequence) || isStoppedAt(latestGroup, coordinatorBot.id, message.sequence)) {
      groupsStore.deletePending(summaryOpId);
      return { deferred: false, summaryRes: { status: 'stopped', stopped: true, reply: '', error: null } };
    }
    if (!liveCoord || liveCoord.paused || !(latestGroup.botIds ?? []).includes(liveCoord.id)) {
      groupsStore.deletePending(summaryOpId);
      const reason = !liveCoord ? 'coordinator_not_found' : (liveCoord.paused ? 'coordinator_paused' : 'coordinator_removed');
      return { deferred: false, summaryRes: { status: 'error', stopped: false, reply: '', error: reason } };
    }
    if (!admissionOpen()) {
      groupsStore.registerOperation?.(summaryOpId, messageId);
      groupsStore.enqueuePendingOnce?.(summaryOpId, groupId, {
        messageId,
        rootRequestId: message.rootRequestId || messageId,
        rootSequence: message.sequence,
        botId: liveCoord.id,
        sessionId: null,
        threadId,
        phase: 'summary',
        planRevision,
      });
      return { deferred: true, pausedMsg: beforeSummaryMsg };
    }
    const summaryRes = await runCoordinatorSummary({ group, message, threadId, coordinatorBot: liveCoord, planRevision, results });
    return { deferred: false, summaryRes };
  }

  /** @param {any} params */
  function finalizeBlockedPlan({ groupId, messageId, threadId, planRevision, stepPlans, dagResult, results }) {
    const finishedAt = Date.now();
    const blockedByStepId = new Map(dagResult.blockedSteps.map((/** @type {any} */ b) => [b.stepId, b]));
    const blockedByOpId = new Map(dagResult.blockedSteps.map((/** @type {any} */ b) => [b.operationId, b]));
    for (const b of dagResult.blockedSteps) {
      if (b.operationId) groupsStore.deletePending(b.operationId);
    }
    for (const plan of stepPlans) {
      if (plan.operationId && !dagResult.completedIds.has(plan.stepId)) {
        groupsStore.deletePending(plan.operationId);
      }
    }
    groupsStore.deletePending(buildPlanSummaryOperationId(groupId, messageId, planRevision));
    groupsStore.updateMessage(messageId, (/** @type {any} */ msg) => {
      const nextSteps = (msg.planGate?.steps ?? []).map((/** @type {any} */ s) => {
        const hit = blockedByStepId.get(s.stepId);
        if (!hit || TERMINAL_STEP_STATUSES.has(s.status)) return s;
        return { ...s, status: 'error', error: hit.reason };
      });
      const nextTurns = (msg.turns ?? []).map((/** @type {any} */ t) => {
        const hit = blockedByOpId.get(t.operationId);
        if (!hit || TERMINAL_STEP_STATUSES.has(t.status)) return t;
        const startedAt = Number.isFinite(t.startedAt) ? t.startedAt : finishedAt;
        return { ...t, status: 'error', error: hit.reason, startedAt, finishedAt, durationMs: Math.max(0, finishedAt - startedAt) };
      });
      return {
        ...msg,
        turns: nextTurns,
        planGate: {
          ...msg.planGate,
          status: 'failed',
          error: dagResult.reason,
          blockedReason: dagResult.reason,
          blockedSteps: dagResult.blockedSteps,
          steps: nextSteps,
          completedAt: finishedAt,
          updatedAt: finishedAt,
        },
      };
    });
    eventBus.emit({ kinds: ['groups'] });
    const refreshed = findGroupMessage(groupId, messageId, threadId).message;
    return {
      outcome: 'blocked',
      deferredByLock: false,
      alreadyExecuting: false,
      planRevision,
      message: refreshed,
      planGate: refreshed.planGate,
      summary: refreshed.planGate?.summary ?? '',
      results,
      blockedReason: dagResult.reason,
      blockedSteps: dagResult.blockedSteps,
    };
  }

  /** @param {any} params */
  async function executeClaimedPlan({ groupId, messageId, threadId, planRevision, maxConcurrency, coordinatorBot, stepPlans }) {
    const current = findGroupMessage(groupId, messageId, threadId);
    const { group, message } = current;
    const gate = message.planGate ?? {};
    const { results, completedIds, blockedIds, blockedReasons, remainingPlans } = partitionCompletedSteps(message, gate, stepPlans);

    const dagResult = await runDagBounded(
      remainingPlans,
      maxConcurrency,
      async (/** @type {any} */ plan) => {
        if (!admissionOpen()) return { deferred: true };
        return executeSinglePlanStep({ groupId, messageId, threadId, planRevision, group, message, gate }, plan, results);
      },
      { initialCompletedIds: completedIds, initialBlockedIds: blockedIds, initialBlockedReasons: blockedReasons, shouldStop: () => !admissionOpen() },
    );

    if (dagResult.outcome === 'deferred_by_lock') {
      const pausedMsg = findGroupMessage(groupId, messageId, threadId).message;
      return {
        outcome: 'deferred_by_lock',
        deferredByLock: true,
        alreadyExecuting: false,
        planRevision,
        message: pausedMsg,
        planGate: pausedMsg.planGate,
        summary: pausedMsg.planGate?.summary ?? '',
        results,
      };
    }
    if (dagResult.outcome === 'blocked') {
      return finalizeBlockedPlan({ groupId, messageId, threadId, planRevision, stepPlans, dagResult, results });
    }

    const latestGroup = groupsStore.getGroup(groupId);
    const groupStopped = !latestGroup
      || isStoppedAt(latestGroup, '*', message.sequence)
      || isStoppedAt(latestGroup, coordinatorBot.id, message.sequence);
    const allStopped = results.length > 0 && results.every((r) => r.status === 'stopped');
    if (groupStopped || allStopped) {
      groupsStore.deletePending(buildPlanSummaryOperationId(groupId, messageId, planRevision));
      markPlanGateTerminated(messageId, 'stopped', null);
      eventBus.emit({ kinds: ['groups'] });
      const stoppedMsg = findGroupMessage(groupId, messageId, threadId).message;
      return { outcome: 'stopped', alreadyExecuting: false, planRevision, message: stoppedMsg, planGate: stoppedMsg.planGate, summary: '', results };
    }

    const summaryOutcome = await runOrDeferSummary({ group, message, groupId, messageId, threadId, coordinatorBot, planRevision, results });
    if (summaryOutcome.deferred) {
      return {
        outcome: 'deferred_by_lock',
        deferredByLock: true,
        alreadyExecuting: false,
        planRevision,
        message: summaryOutcome.pausedMsg,
        planGate: summaryOutcome.pausedMsg.planGate,
        summary: summaryOutcome.pausedMsg.planGate?.summary ?? '',
        results,
      };
    }
    const { summaryRes } = summaryOutcome;
    const allFailed = results.length > 0 && results.every((r) => r.status === 'error');
    const finalStatus = (summaryRes.stopped || summaryRes.status === 'stopped')
      ? 'stopped'
      : ((allFailed || summaryRes.status === 'error') ? 'failed' : 'completed');
    const finishedAt = Date.now();
    groupsStore.updateMessage(messageId, (/** @type {any} */ msg) => ({
      ...msg,
      planGate: {
        ...msg.planGate,
        status: finalStatus,
        summary: summaryRes.reply ?? null,
        ...(finalStatus === 'failed' && summaryRes.error ? { error: summaryRes.error } : {}),
        completedAt: finishedAt,
        updatedAt: finishedAt,
      },
    }));
    eventBus.emit({ kinds: ['groups'] });
    const refreshed = findGroupMessage(groupId, messageId, threadId).message;
    return { outcome: finalStatus, alreadyExecuting: false, planRevision, message: refreshed, planGate: refreshed.planGate, summary: summaryRes.reply ?? '', results };
  }

  /** @param {any} params */
  function hydrateSingleStep({ step, group, message, groupId, messageId, resolvedThreadId, rev }) {
    const bot = botsStore.getBot(step.botId) ?? null;
    const operationId = cleanStr(step.operationId) || buildPlanStepOperationId(groupId, messageId, rev, step.stepId);
    const outcome = resolvePersistedStepOutcome(message, { ...step, operationId });
    const turn = (message.turns ?? []).find((/** @type {any} */ t) => t.operationId === operationId);
    const pending = groupsStore.getPending(operationId);
    const sessionId = pending?.context?.sessionId
      || turn?.sessionId
      || (bot ? group.memberSessionIds?.[memberSessionKey(bot.id, resolvedThreadId)] : null)
      || null;
    return {
      operationId,
      needsResume: !outcome.terminal,
      plan: {
        ...step,
        botId: step.botId,
        botName: step.botName || bot?.name || step.botId,
        planRevision: rev,
        stepKey: step.stepKey || buildPlanStepKey(rev, step.stepId),
        operationId,
        bot,
        sessionId,
        quotedHistory: pending?.context?.quotedHistory ?? null,
      },
    };
  }

  /** @param {any} params */
  function hydrateResumeSteps({ group, message, groupId, messageId, resolvedThreadId, gate, rev }) {
    const hydratedSteps = [];
    const resumedOperations = [];
    for (const step of (Array.isArray(gate.steps) ? gate.steps : [])) {
      const hydrated = hydrateSingleStep({ step, group, message, groupId, messageId, resolvedThreadId, rev });
      if (hydrated.needsResume) resumedOperations.push(hydrated.operationId);
      hydratedSteps.push(hydrated.plan);
    }
    const summaryOpId = buildPlanSummaryOperationId(groupId, messageId, rev);
    const summaryTurn = (message.turns ?? []).find((/** @type {any} */ t) => t.operationId === summaryOpId);
    if (resumedOperations.length === 0 && !(summaryTurn && TERMINAL_STEP_STATUSES.has(summaryTurn.status))) {
      resumedOperations.push(summaryOpId);
    }
    return { hydratedSteps, resumedOperations, summaryOpId };
  }

  /**
   * @param {any} group
   * @param {string} coordId
   * @param {number} seq
   * @returns {{ ok: true, coordinatorBot: any } | { ok: false, status: 'failed' | 'stopped', reason: string | null }}
   */
  function checkPlanCoordinatorForResume(group, coordId, seq) {
    if (isStoppedAt(group, '*', seq) || (coordId && isStoppedAt(group, coordId, seq))) {
      return { ok: false, status: /** @type {'stopped'} */ ('stopped'), reason: null };
    }
    const coordinatorBot = coordId ? botsStore.getBot(coordId) : null;
    if (!coordinatorBot || coordinatorBot.paused || !(group.botIds ?? []).includes(coordinatorBot.id)) {
      const reason = !coordinatorBot ? 'coordinator_not_found' : (coordinatorBot.paused ? 'coordinator_paused' : 'coordinator_removed');
      return { ok: false, status: /** @type {'failed'} */ ('failed'), reason };
    }
    return { ok: true, coordinatorBot };
  }

  /** @param {{ groupId: any, messageId: any, threadId?: string, planRevision?: number | null }} params */
  async function resumeExecutingPlan({ groupId, messageId, threadId = '', planRevision = null }) {
    if (!admissionOpen()) return { kind: 'deferred_by_lock', resumedOperations: [] };
    let found;
    try { found = findGroupMessage(groupId, messageId, threadId); } catch { return { kind: 'discarded', resumedOperations: [] }; }
    const { group, message, threadId: resolvedThreadId } = found;
    const gate = message.planGate;
    if (!gate || gate.status !== 'executing') return { kind: 'discarded', resumedOperations: [] };
    const rev = Number.isInteger(gate.planRevision) && gate.planRevision > 0
      ? gate.planRevision
      : (typeof planRevision === 'number' && Number.isInteger(planRevision) && planRevision > 0 ? planRevision : 1);
    const execKey = planExecutionKey(groupId, messageId, rev);
    if (activePlanExecutions.has(execKey)) return { kind: 'active', resumedOperations: [] };

    const coordId = cleanStr(gate.coordinatorBotId || group.replyMode?.coordinatorBotId);
    const coordCheck = checkPlanCoordinatorForResume(group, coordId, message.sequence);
    if (!coordCheck.ok) {
      markPlanGateTerminated(messageId, coordCheck.status, coordCheck.reason);
      eventBus.emit({ kinds: ['groups'] });
      return { kind: 'discarded', resumedOperations: [] };
    }

    const { hydratedSteps, resumedOperations, summaryOpId } = hydrateResumeSteps({ group, message, groupId, messageId, resolvedThreadId, gate, rev });
    const maxConcurrency = Math.max(1, Math.min(Number(gate.maxConcurrency) || MAX_PLAN_CONCURRENCY, MAX_PLAN_CONCURRENCY));
    activePlanExecutions.set(execKey, { groupId, messageId, planRevision: rev, threadId: resolvedThreadId });
    const job = executeClaimedPlan({
      groupId, messageId, threadId: resolvedThreadId, planRevision: rev, maxConcurrency,
      coordinatorBot: coordCheck.coordinatorBot, stepPlans: hydratedSteps,
    }).catch((err) => {
      markPlanGateTerminated(messageId, 'failed', String(/** @type {any} */ (err)?.message ?? err));
      for (const s of hydratedSteps) groupsStore.deletePending(s.operationId);
      groupsStore.deletePending(summaryOpId);
      eventBus.emit({ kinds: ['groups'] });
      return null;
    }).finally(() => { activePlanExecutions.delete(execKey); });
    return { kind: 'resumed', resumedOperations, job };
  }

  /** @param {any} params */
  async function launchResumedPhase1({ groupId, resolvedThreadId, group, message, coordinatorBot, pending, parsed, turnEntry, inFlightPendingOps, enqueueGroupOp }) {
    inFlightPendingOps.add(pending.operationId);
    let sessionId = parsed.sessionId || turnEntry?.sessionId || null;
    if (!sessionId) {
      try {
        sessionId = await enqueueGroupOp(groupId, () => ensureMemberSession(groupsStore.getGroup(groupId), coordinatorBot, resolvedThreadId));
      } catch {
        inFlightPendingOps.delete(pending.operationId);
        return { kind: 'failed' };
      }
    }
    if (!admissionOpen()) {
      inFlightPendingOps.delete(pending.operationId);
      return { kind: 'deferred_by_lock' };
    }
    const quotedHistory = parsed.quotedHistory
      ?? buildQuotedRoomHistory(groupsStore.readMessages(groupId, { threadId: resolvedThreadId, limit: 40 }).messages, null, { botId: coordinatorBot.id, sessionId });
    const job = driveCoordinatorPhase1({
      group, ownerMessage: message, coordinatorBot, sessionId, operationId: pending.operationId, quotedHistory,
    }).catch((/** @type {unknown} */ err) => {
      markPlanGateTerminated(message.id, 'failed', String(/** @type {any} */ (err)?.message ?? err));
      groupsStore.deletePending(pending.operationId);
      eventBus.emit({ kinds: ['groups'] });
      return null;
    }).finally(() => { inFlightPendingOps.delete(pending.operationId); });
    return { kind: 'resumed', operationId: pending.operationId, job };
  }

  /** @param {string} groupId @param {any} parsed */
  function findPlanningMessage(groupId, parsed) {
    if (!parsed.messageId) return null;
    try {
      const found = findGroupMessage(groupId, parsed.messageId, parsed.threadId);
      return found.message.planGate?.status === 'planning' ? found : null;
    } catch {
      return null;
    }
  }

  /**
   * Resume a pending Coordinator Plan Phase 1 (`phase === 'plan'`) safely without
   * falling into regular group reply / `@Name` handoff routing.
   * @param {{ groupId: string, pending: any, activeTurns: Map<string, any>, inFlightPendingOps: Set<string>, enqueueGroupOp: any }} params
   */
  async function resumePlanningPhase({ groupId, pending, activeTurns, inFlightPendingOps, enqueueGroupOp }) {
    if (!admissionOpen()) return { kind: 'deferred_by_lock' };
    if (activeTurns.has(pending.operationId) || inFlightPendingOps.has(pending.operationId)) return { kind: 'active' };
    const parsed = parsePendingContext(pending);
    const found = findPlanningMessage(groupId, parsed);
    if (!found) {
      groupsStore.deletePending(pending.operationId);
      return { kind: 'discarded' };
    }
    const { group, message, threadId: resolvedThreadId } = found;
    const coordId = cleanStr(message.planGate.coordinatorBotId || group.replyMode?.coordinatorBotId || parsed.botId);
    const coordCheck = checkPlanCoordinatorForResume(group, coordId, parsed.rootSequence ?? message.sequence ?? 0);
    if (!coordCheck.ok) {
      markPlanGateTerminated(message.id, coordCheck.status, coordCheck.reason);
      groupsStore.deletePending(pending.operationId);
      eventBus.emit({ kinds: ['groups'] });
      return { kind: 'discarded' };
    }
    const turnEntry = (message.turns ?? []).find((/** @type {any} */ t) => t.operationId === pending.operationId) ?? null;
    if (turnEntry && TERMINAL_STEP_STATUSES.has(turnEntry.status)) {
      finalizeCoordinatorPhase1({
        groupId, ownerMessageId: message.id, ownerMessageSeq: message.sequence,
        coordinatorBotId: coordCheck.coordinatorBot.id, operationId: pending.operationId,
        res: {
          botId: coordCheck.coordinatorBot.id, status: turnEntry.status,
          stopped: turnEntry.status === 'stopped', reply: turnEntry.reply ?? '', error: turnEntry.error ?? null,
        },
      });
      return { kind: 'resumed', operationId: pending.operationId, job: Promise.resolve() };
    }
    return launchResumedPhase1({
      groupId, resolvedThreadId, group, message, coordinatorBot: coordCheck.coordinatorBot,
      pending, parsed, turnEntry, inFlightPendingOps, enqueueGroupOp,
    });
  }

  return { prepareApprovedStepPlans, executeClaimedPlan, resumeExecutingPlan, resumePlanningPhase, recordPlanStepResult };
}
