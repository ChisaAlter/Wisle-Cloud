/**
 * Pending delivery recovery (`resumePending`) and side-effect-free activity
 * inspection (`inspectActiveWork`) extracted from `groups-service.js`.
 */
import { buildQuotedRoomHistory } from '../../src/shared/index.js';
import { isStoppedAt } from './groups-store.js';
import {
  DEAD_TURN_STATUSES,
  markTurnStopped,
  parsePendingContext,
  shouldDiscardPending,
} from './groups-handoff.js';

const PLAN_PHASES = new Set(['plan', 'execute', 'summary']);

/** @param {any} groupId @param {any} pendingList */
function partitionPendingForGroup(groupId, pendingList) {
  /** @type {any[]} */
  const pendingPlanPhases = [];
  /** @type {Map<string, { groupId: string, messageId: string, threadId: string, planRevision: number | null, pendingOps: any[] }>} */
  const pendingPlans = new Map();
  /** @type {any[]} */
  const regularPending = [];

  for (const pending of pendingList) {
    const parsed = parsePendingContext(pending);
    if (parsed.phase === 'plan') {
      pendingPlanPhases.push(pending);
      continue;
    }
    const isExecOrSummary = parsed.phase === 'execute' || parsed.phase === 'summary';
    if (isExecOrSummary && parsed.messageId) {
      const planKey = `${groupId}:${parsed.messageId}:r${parsed.planRevision ?? 1}`;
      let entry = pendingPlans.get(planKey);
      if (!entry) {
        entry = {
          groupId,
          messageId: parsed.messageId,
          threadId: parsed.threadId,
          planRevision: parsed.planRevision,
          pendingOps: [],
        };
        pendingPlans.set(planKey, entry);
      }
      entry.pendingOps.push(pending);
    } else {
      regularPending.push(pending);
    }
  }
  return { pendingPlanPhases, pendingPlans, regularPending };
}

/** @param {any} deps */
export function createGroupsResumer(deps) {
  const {
    groupsStore,
    botsStore,
    eventBus,
    activeTurns,
    inFlightPendingOps,
    isAdmissionOpen,
    findPendingOwnerMessage,
    sweepGroupDeadTurns,
    enqueueGroupOp,
    ensureMemberSession,
    driveMemberReply,
    resumeExecutingPlan,
    resumePlanningPhase,
    listActivePlanExecutions,
    logger,
  } = deps;

  /** @param {any} group @param {any} pending */
  function resolvePendingMetadata(group, pending) {
    const parsed = parsePendingContext(pending);
    const bot = parsed.botId ? botsStore.getBot(parsed.botId) : null;
    const latestGroup = groupsStore.getGroup(group.id);
    const ownerMessage = findPendingOwnerMessage(group.id, parsed.threadId, pending);
    const seq = parsed.rootSequence ?? (ownerMessage?.sequence ?? 0);
    const turnEntry = ownerMessage?.turns?.find((/** @type {any} */ t) => t.operationId === pending.operationId) ?? null;
    const planStepEntry = parsed.stepId
      ? (ownerMessage?.planGate?.steps ?? []).find((/** @type {any} */ s) => s.operationId === pending.operationId || s.stepId === parsed.stepId) ?? null
      : null;
    return { parsed, bot, latestGroup, ownerMessage, seq, turnEntry, planStepEntry };
  }

  /** @param {any} group @param {any} pending */
  async function resumeOnePending(group, pending) {
    if (!isAdmissionOpen()) return { kind: 'deferred_by_lock' };
    const meta = resolvePendingMetadata(group, pending);
    if (meta.parsed.phase && PLAN_PHASES.has(meta.parsed.phase)) {
      throw Object.assign(
        new Error(`Plan phase "${meta.parsed.phase}" must not enter regular group resume (${pending.operationId})`),
        { code: 'internal_error' },
      );
    }
    if (shouldDiscardPending({ ...meta, isStoppedAt })) {
      groupsStore.deletePending(pending.operationId);
      if (meta.ownerMessage && meta.turnEntry && DEAD_TURN_STATUSES.has(meta.turnEntry.status)) {
        markTurnStopped(groupsStore, meta.ownerMessage.id, pending.operationId);
      }
      return { kind: 'discarded' };
    }
    if (activeTurns.has(pending.operationId) || inFlightPendingOps.has(pending.operationId)) return { kind: 'active' };

    inFlightPendingOps.add(pending.operationId);
    let sessionId = meta.parsed.sessionId;
    if (!sessionId) {
      try {
        sessionId = await enqueueGroupOp(group.id, () => ensureMemberSession(groupsStore.getGroup(group.id), meta.bot, meta.parsed.threadId));
      } catch (err) {
        inFlightPendingOps.delete(pending.operationId);
        logger?.warn?.(`[dsh-bots:groups] resume session failed for ${meta.bot.id}:`, err);
        return { kind: 'failed' };
      }
    }
    if (!isAdmissionOpen()) {
      inFlightPendingOps.delete(pending.operationId);
      return { kind: 'deferred_by_lock' };
    }
    const quotedHistory = meta.parsed.quotedHistory
      ?? buildQuotedRoomHistory(groupsStore.readMessages(group.id, { threadId: meta.parsed.threadId, limit: 40 }).messages, null, { botId: meta.bot.id, sessionId });

    const job = driveMemberReply({
      groupId: group.id,
      threadId: meta.parsed.threadId,
      ownerMessage: meta.ownerMessage,
      bot: meta.bot,
      sessionId,
      operationId: pending.operationId,
      quotedHistory,
      triggerText: meta.parsed.triggerText,
      authorName: meta.parsed.authorName,
      handoff: meta.parsed.handoff,
    }).catch(() => null).finally(() => {
      inFlightPendingOps.delete(pending.operationId);
    });
    return { kind: 'resumed', operationId: pending.operationId, job };
  }

  /** @param {any} group @param {any[]} pendingPlanPhases @param {any} stats */
  async function resumeGroupPlanPhases(group, pendingPlanPhases, stats) {
    for (const pending of pendingPlanPhases) {
      if (!isAdmissionOpen()) break;
      const res = await resumePlanningPhase({
        groupId: group.id,
        pending,
        activeTurns,
        inFlightPendingOps,
        enqueueGroupOp,
      });
      if (res.kind === 'discarded') {
        stats.discardedCount += 1;
      } else if (res.kind === 'resumed' && res.operationId) {
        stats.resumedOperations.push(res.operationId);
        if (res.job) stats.jobs.push(res.job.catch(() => null));
      }
    }
  }

  /** @param {any} pendingPlans @param {any} stats */
  async function resumeGroupPlans(pendingPlans, stats) {
    for (const planEntry of pendingPlans.values()) {
      if (!isAdmissionOpen()) break;
      const planRes = await resumeExecutingPlan(planEntry);
      if (planRes.kind === 'discarded') {
        for (const p of planEntry.pendingOps) {
          groupsStore.deletePending(p.operationId);
          stats.discardedCount += 1;
        }
      } else if (planRes.kind === 'resumed' && planRes.job) {
        stats.resumedOperations.push(...(planRes.resumedOperations ?? []));
        stats.jobs.push(planRes.job.catch(() => null));
      }
    }
  }

  /** @param {any} group @param {any} regularPending @param {any} stats */
  async function resumeGroupRegular(group, regularPending, stats) {
    for (const pending of regularPending) {
      if (!isAdmissionOpen()) break;
      const res = await resumeOnePending(group, pending);
      if (res.kind === 'discarded') {
        stats.discardedCount += 1;
      } else if (res.kind === 'resumed' && res.operationId && res.job) {
        stats.resumedOperations.push(res.operationId);
        stats.jobs.push(res.job);
      }
    }
  }

  async function resumePending({ waitForReplies = false } = {}) {
    if (!isAdmissionOpen()) {
      return { resumedCount: 0, cleanedDeadCount: 0, discardedCount: 0, operations: [], deferredByLock: true };
    }
    const stats = { jobs: [], resumedOperations: [], cleanedDeadCount: 0, discardedCount: 0 };

    for (const group of groupsStore.listGroups()) {
      const pendingList = groupsStore.listPending(group.id);
      const pendingIds = new Set(pendingList.map((/** @type {any} */ p) => p.operationId));
      stats.cleanedDeadCount += sweepGroupDeadTurns(group, pendingIds);
      const { pendingPlanPhases, pendingPlans, regularPending } = partitionPendingForGroup(group.id, pendingList);
      await resumeGroupPlanPhases(group, pendingPlanPhases, stats);
      await resumeGroupPlans(pendingPlans, stats);
      await resumeGroupRegular(group, regularPending, stats);
    }

    if (stats.cleanedDeadCount > 0 || stats.discardedCount > 0 || stats.resumedOperations.length > 0) {
      eventBus.emit({ kinds: ['groups'] });
    }
    if (waitForReplies && stats.jobs.length > 0) await Promise.all(stats.jobs);
    return {
      resumedCount: stats.resumedOperations.length,
      cleanedDeadCount: stats.cleanedDeadCount,
      discardedCount: stats.discardedCount,
      operations: stats.resumedOperations,
    };
  }

  function inspectActiveWork() {
    /** @type {Array<{ kind: string, id: string, groupId: string, botId?: string, stepId?: string | null, detail: string }>} */
    const items = [];
    const seenOps = new Set();

    for (const turn of activeTurns.values()) {
      seenOps.add(turn.operationId);
      items.push({
        kind: 'bot-group-turn',
        id: String(turn.operationId),
        groupId: String(turn.groupId),
        botId: String(turn.botId),
        detail: 'running',
      });
    }

    const activePlanKeys = new Set();
    for (const group of groupsStore.listGroups()) {
      for (const pending of groupsStore.listPending(group.id)) {
        if (seenOps.has(pending.operationId)) continue;
        seenOps.add(pending.operationId);
        const parsed = parsePendingContext(pending);
        const isPlan = parsed.phase === 'execute' || parsed.phase === 'summary' || parsed.phase === 'plan';
        if (isPlan && parsed.messageId) {
          const rev = parsed.planRevision ?? (parsed.phase === 'plan' ? 0 : 1);
          activePlanKeys.add(`${group.id}:${parsed.messageId}:r${rev}`);
        }
        items.push({
          kind: isPlan ? 'bot-group-plan' : 'bot-group-turn',
          id: String(pending.operationId),
          groupId: String(group.id),
          ...(parsed.botId ? { botId: parsed.botId } : {}),
          ...(parsed.stepId ? { stepId: parsed.stepId } : {}),
          detail: isPlan
            ? (parsed.phase === 'plan' ? 'planning' : (parsed.phase === 'summary' ? 'summarizing' : 'executing'))
            : 'pending',
        });
      }
    }

    for (const exec of listActivePlanExecutions()) {
      const key = `${exec.groupId}:${exec.messageId}:r${exec.planRevision}`;
      if (activePlanKeys.has(key)) continue;
      items.push({ kind: 'bot-group-plan', id: key, groupId: String(exec.groupId), detail: 'executing' });
    }
    return items;
  }

  return { resumePending, inspectActiveWork };
}
