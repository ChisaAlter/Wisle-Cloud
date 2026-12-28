/**
 * Multi-Bot Group Chat runtime service.
 * Combines `groups-store.js` (6 SQLite tables) with shared mention parsing,
 * <=24KB `<quoted_room_history>`, attachment image passthrough, two-phase
 * Coordinator Plan-Gate (`awaiting_approval` -> bounded DAG <=3, `depth <= 6`),
 * per-group serialized operation queue, startup crash recovery (`resumePending`),
 * real in-flight turn cancellation in `stop()`, and `@Name` bot handoffs.
 */
import crypto from 'node:crypto';
import { beginDesktopAdmission } from 'dsh-shared/managed-task-runtime';
import {
  BOT_GROUP_MEMBER_SESSION_PREFIX,
  buildQuotedRoomHistory,
  parseGroupMentions,
  suggestGroupName,
} from '../../src/shared/index.js';
import {
  isStrictlyQuietResult,
  normalizeQuietDelivery,
} from '../../src/shared/bot-quiet-result.js';
import { isStoppedAt } from './groups-store.js';
import { botMetaDir } from './fs-home.js';
import { cleanupDeletedGroupResources } from './delete-cleanup.js';
import { BOT_OWNER_GROUP_MEMBER } from './session-runtime.js';
import { listCrossHostGroupDeliveries, submitCrossHostGroupDelivery } from './resident-fencing.js';

export { listCrossHostGroupDeliveries, submitCrossHostGroupDelivery };
import {
  DEAD_TURN_STATUSES,
  HANDOFF_EXCERPT_AFTER,
  HANDOFF_EXCERPT_BEFORE,
  HANDOFF_EXCERPT_LIMIT,
  advanceStoppedPlanGates,
  buildGroupTurnPrompt,
  buildHandoffTurnAndPlan,
  enrichGroupRecord,
  excerptAroundMention,
  extractHandoffMentions,
  markTurnStopped,
  maskGroupHandoffProse,
  memberSessionKey,
  normalizeGroupTurnOutcome,
  parsePendingContext,
  shouldDiscardPending,
  shouldMarkQuietWake,
  sweepDeadTurnsInMessages,
  toSharedGroupShape,
  updateMessageTurn,
} from './groups-handoff.js';
import {
  COORDINATOR_META_KEY,
  MAX_PLAN_CONCURRENCY,
  MAX_PLAN_DEPTH,
  createCoordinatorPlanGate,
  firstText,
  parseCoordinatorReplyMode,
  resolveStoredCoordinatorId,
  validatePlanSteps,
} from './groups-plan-gate.js';
import { annotateWakeMessageIfNeeded, createGroupTurnDriver, normalizeInputImages } from './groups-turns.js';
import { createGroupsResumer } from './groups-resume.js';

export {
  HANDOFF_EXCERPT_AFTER,
  HANDOFF_EXCERPT_BEFORE,
  HANDOFF_EXCERPT_LIMIT,
  MAX_PLAN_CONCURRENCY,
  MAX_PLAN_DEPTH,
  buildGroupTurnPrompt,
  excerptAroundMention,
  extractHandoffMentions,
  maskGroupHandoffProse,
  validatePlanSteps,
};

/** @param {any} bot @param {any} started */
function buildMemberSessionStartError(bot, started) {
  const code = String(started?.code || started?.error || 'session_unavailable');
  const reason = String(started?.refusal?.reason || code);
  return Object.assign(new Error(`Failed to start group member session for ${bot.name}: ${reason}`), {
    code,
    ...(started?.refusal ? { refusal: started.refusal } : {}),
    ...(started?.blocked ? { blocked: true } : {}),
  });
}

/** Create a per-group serialized queue that never leaks unhandled rejections on `finally`. */
function createSafeGroupOpQueue() {
  /** @type {Map<string, Promise<void>>} */
  const queues = new Map();
  /** @template T @param {string} groupId @param {() => T | Promise<T>} fn @returns {Promise<T>} */
  return (groupId, fn) => {
    const key = String(groupId);
    const prev = queues.get(key) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    const settled = next.then(() => undefined, () => undefined).finally(() => {
      if (queues.get(key) === settled) queues.delete(key);
    });
    queues.set(key, settled);
    return next;
  };
}

/**
 * Create the multi-bot groups runtime service.
 * @param {{
 *   ctx?: any, db?: any, dshHome?: string, botsStore: any, groupsStore: any,
 *   workStore?: any, memoryService?: any, sessionRuntime: any, executionEngine?: any,
 *   eventBus: any, logger?: any,
 *   getConnectorsService?: () => any, connectorsService?: any,
 *   getAutomationsService?: () => any, automationsService?: any,
 * }} deps
 */
export function createGroupsService(deps) {
  const { ctx = null, db = null, dshHome = '', botsStore, groupsStore, sessionRuntime, eventBus, executionEngine = null, logger = console } = deps;

  const enqueueGroupOp = createSafeGroupOpQueue();
  /** @type {Map<string, { operationId: string, groupId: string, botId: string, sessionId: string, messageId: string, rootSequence: number, startedAt?: number }>} */
  const activeTurns = new Map();
  /** @type {Set<string>} */
  const inFlightPendingOps = new Set();

  function isAdmissionOpen() {
    const admission = ctx?.get?.('desktopTaskAdmission');
    if (!admission || typeof admission.check !== 'function') return true;
    return Boolean(admission.check());
  }

  /** @param {string} label */
  function beginAdmission(label) {
    return beginDesktopAdmission(ctx, label, {
      lockedMessage: '应用正在维护或退出，暂不派发新的群协作任务。',
    });
  }

  /** @param {any} group */
  function enrichGroup(group) {
    if (!group) return null;
    const coordId = resolveStoredCoordinatorId(group);
    const cleanedSessions = { ...(group.memberSessionIds ?? {}) };
    delete cleanedSessions[COORDINATOR_META_KEY];
    const enriched = enrichGroupRecord({ ...group, memberSessionIds: cleanedSessions }, botsStore);
    const replyMode = coordId ? { kind: 'coordinator', coordinatorBotId: coordId } : enriched.replyMode;
    return { ...enriched, replyMode };
  }

  function list() {
    const plans = new Map();
    for (const { groupId, ...ref } of groupsStore.listPendingPlans()) {
      if (!plans.has(groupId)) plans.set(groupId, []);
      plans.get(groupId).push(ref);
    }
    return groupsStore.listGroups().map((/** @type {any} */ group) => ({
      ...enrichGroup(group), pendingPlans: plans.get(group.id) ?? [],
    }));
  }

  /** @param {Record<string, any>} [params] */
  function create(params = {}) {
    const botIds = Array.isArray(params.botIds) ? params.botIds : [];
    const memberBots = botIds.map((/** @type {string} */ id) => botsStore.getBot(id)).filter(Boolean);
    if (memberBots.length < 2) {
      throw Object.assign(new Error('A group requires at least 2 existing bots'), { code: 'invalid_argument' });
    }
    const validIds = memberBots.map((/** @type {any} */ b) => b.id);
    const coordMode = parseCoordinatorReplyMode(params.replyMode, validIds);
    const name = String(params.name ?? '').trim()
      || suggestGroupName(memberBots.map((/** @type {any} */ b) => b.name))
      || 'Bot Group';
    const created = groupsStore.createGroup({
      id: params.id,
      name,
      botIds: validIds,
      replyMode: coordMode ? { kind: 'bot', botId: coordMode.coordinatorBotId } : params.replyMode,
      avatar: params.avatar ?? null,
      avatarColor: params.avatarColor ?? null,
      ...(coordMode ? { memberSessionIds: { [COORDINATOR_META_KEY]: coordMode.coordinatorBotId } } : {}),
    });
    eventBus.emit({ kinds: ['groups'] });
    return enrichGroup(created);
  }

  /** @param {Record<string, any>} [params] */
  function update(params = {}) {
    const id = String(params.groupId ?? params.id ?? '').trim();
    if (!id) throw Object.assign(new Error('groupId is required'), { code: 'invalid_argument' });
    return enqueueGroupOp(id, async () => {
      const existing = groupsStore.getGroup(id);
      if (!existing) throw Object.assign(new Error(`Group not found: ${id}`), { code: 'not_found' });
      const nextBotIds = Array.isArray(params.botIds) ? params.botIds : existing.botIds;
      const removedIds = Array.isArray(existing.botIds)
        ? existing.botIds.filter((/** @type {string} */ botId) => !nextBotIds.includes(botId))
        : [];
      for (const removedBotId of removedIds) {
        await cancelActiveTurnsForGroup(id, removedBotId);
      }
      /** @type {Record<string, any>} */
      const patch = {};
      for (const key of ['name', 'botIds', 'avatar', 'avatarColor']) {
        if (params[key] !== undefined) patch[key] = params[key];
      }
      if (params.replyMode !== undefined) {
        const coordMode = parseCoordinatorReplyMode(params.replyMode, nextBotIds);
        patch.replyMode = coordMode ? { kind: 'bot', botId: coordMode.coordinatorBotId } : params.replyMode;
        patch.memberSessionIds = { [COORDINATOR_META_KEY]: coordMode ? coordMode.coordinatorBotId : null };
      } else if (removedIds.length > 0) {
        const prevCoord = resolveStoredCoordinatorId(existing);
        if (prevCoord && removedIds.includes(prevCoord)) {
          patch.memberSessionIds = { [COORDINATOR_META_KEY]: null };
        }
      }
      const updated = groupsStore.updateGroup(id, patch, {
        expectedRevision: params.expectedRevision ?? params.revision,
        frozenItemsByBot: params.frozenItemsByBot,
      });
      eventBus.emit({ kinds: ['groups'] });
      return enrichGroup(updated);
    });
  }

  /** @param {string | Record<string, any>} [params] */
  function remove(params = {}) {
    const id = typeof params === 'string' ? params : String(params?.groupId ?? params?.id ?? '');
    if (!id) return Promise.resolve({ deleted: false });
    return enqueueGroupOp(id, async () => {
      const existing = groupsStore.getGroup(id);
      await cancelActiveTurnsForGroup(id, null);
      const deleted = groupsStore.deleteGroup(id);
      if (deleted) {
        cleanupDeletedGroupResources({
          db,
          metaRoot: dshHome ? botMetaDir(dshHome) : '',
          group: existing ?? { id },
          botsStore,
          workStore: deps.workStore ?? null,
          memoryService: deps.memoryService ?? null,
          connectorsService: typeof deps.getConnectorsService === 'function' ? deps.getConnectorsService() : (deps.connectorsService ?? null),
          automationsService: typeof deps.getAutomationsService === 'function' ? deps.getAutomationsService() : (deps.automationsService ?? null),
        });
        eventBus.emit({ kinds: ['groups', 'chats', 'automations'] });
      }
      return { deleted };
    });
  }

  /** @param {string[]} orderedIds */
  function reorder(orderedIds) {
    const listRes = groupsStore.reorderGroups(orderedIds).map(enrichGroup);
    eventBus.emit({ kinds: ['groups'] });
    return listRes;
  }

  /**
   * Rename a group (`name`) and/or a specific thread (`threadId` + `threadTitle`).
   * @param {{ groupId?: string, id?: string, name?: string, threadId?: string, threadTitle?: string | null, title?: string | null, expectedRevision?: number }} [params]
   */
  function renameGroup(params = {}) {
    const groupId = String(params.groupId ?? params.id ?? '').trim();
    if (!groupId) throw Object.assign(new Error('groupId is required'), { code: 'invalid_argument' });
    const tid = params.threadId !== undefined && params.threadId !== null ? String(params.threadId).trim() : '';
    const threadTitle = params.threadTitle !== undefined ? params.threadTitle : (tid ? params.title : undefined);
    return enqueueGroupOp(groupId, () => {
      const updated = typeof groupsStore.renameGroup === 'function'
        ? groupsStore.renameGroup(groupId, {
          name: params.name,
          threadId: tid,
          threadTitle,
          expectedRevision: params.expectedRevision,
        })
        : groupsStore.updateGroup(groupId, { name: params.name }, { expectedRevision: params.expectedRevision });
      eventBus.emit({ kinds: ['groups'] });
      const enriched = enrichGroup(updated);
      const thread = tid ? (enriched.threads ?? []).find((/** @type {any} */ t) => t.id === tid) ?? null : undefined;
      return {
        ok: true,
        group: enriched,
        ...(thread !== undefined ? { thread } : {}),
      };
    });
  }

  /**
   * Sweep stale `Starting…` / `running` turns that have neither a pending row
   * nor an active in-process turn (orphaned after a crash/restart).
   * @param {string} groupId
   * @param {string} [threadId]
   */
  function cleanupDeadTurnsInThread(groupId, threadId = '') {
    const pendingList = groupsStore.listPending(groupId);
    const pendingOps = new Set(pendingList.map((/** @type {any} */ p) => p.operationId));
    const pendingMessageIds = new Set(pendingList.map((/** @type {any} */ p) => p.context?.messageId).filter(Boolean));
    const page = groupsStore.readMessages(groupId, { threadId, limit: 80 });
    const cleaned = sweepDeadTurnsInMessages(groupsStore, page.messages, activeTurns, pendingOps, {
      activePlanExecutions: listActivePlanExecutions(),
      pendingMessageIds,
    });
    if (cleaned > 0) eventBus.emit({ kinds: ['groups'] });
    return cleaned;
  }

  /** @param {Record<string, any>} [params] */
  function read(params = {}) {
    const groupId = String(params.groupId ?? params.id ?? '').trim();
    const group = groupsStore.getGroup(groupId);
    if (!group) throw Object.assign(new Error(`Group not found: ${groupId}`), { code: 'not_found' });
    const threadId = params.threadId ?? '';
    cleanupDeadTurnsInThread(groupId, threadId);
    const page = groupsStore.readMessages(groupId, {
      threadId,
      beforeSequence: params.beforeSequence ?? null,
      afterSequence: params.afterSequence ?? null,
      limit: params.limit ?? 40,
    });
    return { group: enrichGroup(group), ...page };
  }

  /** @param {Record<string, any>} [params] */
  function newThread(params = {}) {
    const groupId = String(params.groupId ?? params.id ?? '').trim();
    if (!groupId) throw Object.assign(new Error('groupId is required'), { code: 'invalid_argument' });
    return enqueueGroupOp(groupId, () => {
      const res = groupsStore.createThread(groupId, {
        threadId: params.threadId,
        title: params.title ?? null,
      });
      eventBus.emit({ kinds: ['groups'] });
      return { group: enrichGroup(res.group), thread: res.thread };
    });
  }

  /** @param {any} group @param {any} bot @param {string} threadId */
  async function ensureMemberSession(group, bot, threadId) {
    const key = memberSessionKey(bot.id, threadId);
    const existing = group.memberSessionIds?.[key];
    if (typeof existing === 'string' && existing.trim()) return existing.trim();
    const requestedSessionId = `${BOT_GROUP_MEMBER_SESSION_PREFIX}${crypto.randomUUID()}`;
    const started = await sessionRuntime.startSideChat(bot.id, {
      sessionId: requestedSessionId, title: `${group.name} · ${bot.name}`, kind: 'group-member', origin: 'group', owner: BOT_OWNER_GROUP_MEMBER,
    });
    const startedId = typeof started?.sessionId === 'string' ? started.sessionId.trim() : '';
    if (!started || started.ok === false || !startedId) throw buildMemberSessionStartError(bot, started);
    groupsStore.updateGroup(group.id, { memberSessionIds: { [key]: startedId } });
    return startedId;
  }

  /** @param {string} groupId @param {string} threadId @param {string} messageId */
  function findMessageById(groupId, threadId, messageId) {
    const message = groupsStore.getMessageById(messageId);
    return message?.groupId === groupId && (message.threadId ?? '') === threadId ? message : null;
  }

  /**
   * Cancel active in-flight `runSingleTurn` sessions for a group (optionally scoped to one bot).
   * @param {string} groupId
   * @param {string | null} botId
   */
  async function cancelActiveTurnsForGroup(groupId, botId) {
    /** @type {Set<string>} */
    const sessionsToCancel = new Set();
    /** @type {Array<{ operationId: string, messageId: string }>} */
    const matchingTurns = [];

    for (const active of activeTurns.values()) {
      if (active.groupId !== groupId) continue;
      if (botId && active.botId !== botId) continue;
      if (active.sessionId) sessionsToCancel.add(active.sessionId);
      matchingTurns.push({ operationId: active.operationId, messageId: active.messageId });
    }

    for (const item of matchingTurns) {
      markTurnStopped(groupsStore, item.messageId, item.operationId, { onlyIfDead: true });
    }

    /** @type {string[]} */
    const cancelledSessionIds = [];
    const cancelFn = typeof sessionRuntime.cancelSession === 'function'
      ? (/** @type {string} */ sid) => sessionRuntime.cancelSession(sid)
      : (typeof sessionRuntime.cancel === 'function' ? (/** @type {string} */ sid) => sessionRuntime.cancel(sid) : null);

    if (cancelFn) {
      for (const sid of sessionsToCancel) {
        try {
          await cancelFn(sid);
          cancelledSessionIds.push(sid);
        } catch {
          // Best-effort cancellation; stop watermark still protects state.
        }
      }
    }
    return cancelledSessionIds;
  }

  /**
   * Schedule idempotent `@Name` mention handoffs triggered by a member bot's reply.
   * @param {{
   *   groupId: string,
   *   threadId: string,
   *   ownerMessage: any,
   *   senderBot: any,
   *   sourceOperationId: string,
   *   cleanReply: string,
   * }} args
   * @returns {Promise<any[]>}
   */
  async function scheduleMentionHandoffs({
    groupId,
    threadId,
    ownerMessage,
    senderBot,
    sourceOperationId,
    cleanReply,
  }) {
    const groupSnapshot = groupsStore.getGroup(groupId);
    if (!groupSnapshot) return [];
    const memberBots = (groupSnapshot.botIds ?? [])
      .map((/** @type {string} */ id) => botsStore.getBot(id))
      .filter(Boolean);
    const mentioned = extractHandoffMentions(cleanReply, memberBots, senderBot.id);
    if (mentioned.length === 0) return [];

    const rootRequestId = ownerMessage.rootRequestId || ownerMessage.id;
    const rootSequence = ownerMessage.sequence;

    const plans = await enqueueGroupOp(groupId, async () => {
      const latestGroup = groupsStore.getGroup(groupId);
      if (!latestGroup) return [];
      const currentMsg = findMessageById(groupId, threadId, ownerMessage.id) ?? ownerMessage;
      const existingTurns = Array.isArray(currentMsg.turns) ? currentMsg.turns : [];
      const existingOpIds = new Set(existingTurns.map((/** @type {any} */ t) => t.operationId));
      const alreadyTargetedBotIds = new Set(existingTurns.map((/** @type {any} */ t) => t.botId));

      const historyNow = groupsStore.readMessages(groupId, { threadId, limit: 40 }).messages;
      /** @type {any[]} */
      const nextPlans = [];
      /** @type {any[]} */
      const newTurnsMeta = [];

      for (const hit of mentioned) {
        const targetBotId = hit.botId;
        if (!(latestGroup.botIds ?? []).includes(targetBotId)) continue;
        const targetBot = botsStore.getBot(targetBotId);
        if (!targetBot || targetBot.paused) continue;
        if (isStoppedAt(latestGroup, targetBotId, rootSequence)) continue;

        const handoffOpId = `handoff:${sourceOperationId}:${targetBotId}`;
        if (existingOpIds.has(handoffOpId)) continue;
        if (alreadyTargetedBotIds.has(targetBotId)) continue;

        let sessionId;
        try { sessionId = await ensureMemberSession(groupsStore.getGroup(groupId), targetBot, threadId); }
        catch (err) { logger?.warn?.(`[dsh-bots:groups] handoff session failed for ${targetBot.id}:`, err); continue; }
        const excerpt = excerptAroundMention(cleanReply, hit.start, hit.end);
        const quotedHistory = buildQuotedRoomHistory(historyNow, null, { botId: targetBot.id, sessionId });
        const built = buildHandoffTurnAndPlan({
          senderBot,
          targetBot,
          sourceOperationId,
          handoffOpId,
          sessionId,
          rootRequestId,
          rootSequence,
          excerpt,
          quotedHistory,
        });

        existingOpIds.add(handoffOpId);
        alreadyTargetedBotIds.add(targetBotId);
        newTurnsMeta.push(built.turnMeta);
        nextPlans.push(built.plan);
      }

      if (newTurnsMeta.length > 0) {
        groupsStore.updateMessage(ownerMessage.id, (/** @type {any} */ msg) => ({
          ...msg,
          rootRequestId,
          turns: [...(msg.turns ?? []), ...newTurnsMeta],
        }));
        for (const plan of nextPlans) {
          groupsStore.enqueuePending(plan.operationId, groupId, {
            messageId: ownerMessage.id,
            rootRequestId,
            rootSequence,
            botId: plan.bot.id,
            sessionId: plan.sessionId,
            threadId,
            quotedHistory: plan.quotedHistory,
            triggerText: plan.triggerText,
            authorName: plan.authorName,
            handoff: plan.handoff,
          });
        }
        eventBus.emit({ kinds: ['groups'] });
      }
      return nextPlans;
    });

    if (plans.length === 0) return [];
    if (!isAdmissionOpen()) return [];
    const latestMessage = findMessageById(groupId, threadId, ownerMessage.id) ?? ownerMessage;
    /** @type {Promise<any>[]} */
    const jobs = plans.map((plan) => driveMemberReply({
      groupId,
      threadId,
      ownerMessage: latestMessage,
      bot: plan.bot,
      sessionId: plan.sessionId,
      operationId: plan.operationId,
      quotedHistory: plan.quotedHistory,
      triggerText: plan.triggerText,
      authorName: plan.authorName,
      handoff: plan.handoff,
    }).catch(() => null));
    return Promise.all(jobs);
  }

  /**
   * Mark a member turn stopped and broadcast groups refresh.
   * @param {string} messageId
   * @param {string} operationId
   * @param {string} botId
   */
  function finishStoppedMemberTurn(messageId, operationId, botId) {
    markTurnStopped(groupsStore, messageId, operationId);
    eventBus.emit({ kinds: ['groups'] });
    return { botId, stopped: true };
  }

  /** @type {(args: any) => Promise<any>} */
  let scheduleHandoffsRef = async () => [];
  const { driveMemberReply } = createGroupTurnDriver({
    botsStore,
    groupsStore,
    sessionRuntime,
    eventBus,
    logger,
    activeTurns,
    finishStoppedMemberTurn,
    scheduleMentionHandoffs: (/** @type {any} */ args) => scheduleHandoffsRef(args),
  });
  scheduleHandoffsRef = scheduleMentionHandoffs;

  const {
    findGroupMessage,
    driveCoordinatorPhase1,
    prepareCoordinatorDispatch,
    prepareDirectDispatch,
    approveGroupPlan,
    resumeExecutingPlan,
    resumePlanningPhase,
    listActivePlanExecutions,
  } = createCoordinatorPlanGate({
    ctx,
    dshHome,
    botsStore,
    groupsStore,
    eventBus,
    enrichGroup,
    ensureMemberSession,
    driveMemberReply,
    executionEngine,
    beginAdmission,
    isAdmissionOpen,
  });

  /** @param {Record<string, any>} [params] */
  async function send(params = {}) {
    const groupId = firstText(params, ['groupId', 'id']);
    const threadId = String(params.threadId ?? '').trim();
    const text = String(params.text ?? '').trim();
    const images = normalizeInputImages(params.images);
    if (!text && images.length === 0) {
      throw Object.assign(new Error('Message text or images are required'), { code: 'invalid_argument' });
    }

    const admissionPermit = beginAdmission(`dsh-bots:group-send:${groupId}`);
    let prepared;
    try {
      prepared = /** @type {any} */ (await enqueueGroupOp(groupId, async () => {
        const rawGroup = groupsStore.getGroup(groupId);
        if (!rawGroup) throw Object.assign(new Error(`Group not found: ${groupId}`), { code: 'not_found' });
        const group = enrichGroup(rawGroup);
        const memberBots = (group.botIds ?? []).map((/** @type {string} */ id) => botsStore.getBot(id)).filter(Boolean);
        const explicitMentions = parseGroupMentions(text, memberBots, group.botIds ?? []).flatMap((m) => m.ids);
        if (group.replyMode?.kind === 'coordinator' && explicitMentions.length === 0) {
          return prepareCoordinatorDispatch({ groupId, threadId, text, images, params });
        }
        return prepareDirectDispatch({ group, groupId, threadId, text, images, params, toSharedGroupShape });
      }));
    } finally {
      admissionPermit.release();
    }

    if (prepared.deduplicated) {
      return { message: prepared.appended.message, deduplicated: true, targetBotIds: prepared.targetBotIds };
    }
    prepared.appended.message = annotateWakeMessageIfNeeded(params, prepared.appended.message, groupsStore);

    if (prepared.kind === 'coordinator') {
      const job = driveCoordinatorPhase1({
        group: prepared.group,
        ownerMessage: prepared.appended.message,
        coordinatorBot: prepared.coordinatorBot,
        sessionId: prepared.sessionId,
        operationId: prepared.opId,
        quotedHistory: prepared.quotedHistory,
      }).catch(() => null);
      if (params.waitForReplies === true) {
        await job;
        return { message: findGroupMessage(groupId, prepared.appended.message.id, threadId).message, deduplicated: false, targetBotIds: prepared.targetBotIds };
      }
      return { message: prepared.appended.message, deduplicated: false, targetBotIds: prepared.targetBotIds };
    }

    const jobs = prepared.dispatchPlans.map((/** @type {any} */ plan) => driveMemberReply({
      groupId,
      threadId,
      ownerMessage: prepared.appended.message,
      bot: plan.bot,
      sessionId: plan.sessionId,
      operationId: plan.operationId,
      quotedHistory: plan.quotedHistory,
    }).catch(() => null));

    if (params.waitForReplies === true) {
      await Promise.all(jobs);
      const refreshed = findMessageById(groupId, threadId, prepared.appended.message.id) ?? prepared.appended.message;
      return { message: refreshed, deduplicated: false, targetBotIds: prepared.targetBotIds };
    }
    return { message: prepared.appended.message, deduplicated: false, targetBotIds: prepared.targetBotIds };
  }

  /**
   * Deliver an automation summary into a group room as a bot post.
   * @param {{ groupId: string, threadId?: string, botId: string, automation: any, text: string }} params
   */
  async function postAutomationResult({ groupId, threadId = '', botId, automation, text }) {
    const cleanGroupId = String(groupId ?? '').trim();
    const bot = botsStore.getBot(botId);
    if (!cleanGroupId || !bot) return null;
    return enqueueGroupOp(cleanGroupId, () => {
      const group = groupsStore.getGroup(cleanGroupId);
      if (!group) return null;
      const appended = groupsStore.appendMessage(cleanGroupId, {
        id: crypto.randomUUID(),
        threadId: String(threadId ?? ''),
        author: { kind: 'bot', id: bot.id, name: bot.name },
        authorBotId: bot.id,
        authorName: bot.name,
        text: String(text ?? ''),
        automation: { id: automation?.id ?? null, name: automation?.name ?? 'Automation' },
        turns: [],
      });
      eventBus.emit({ kinds: ['groups'] });
      return appended;
    });
  }

  /**
   * Run an automation directly inside a member bot's group-room session.
   * @param {{ groupId: string, threadId?: string, botId: string, automation: any, prompt: string, triggerKind?: string, sourceKind?: string }} params
   */
  async function runAutomationInGroup({ groupId, threadId = '', botId, automation, prompt, triggerKind = 'schedule', sourceKind = 'dsh-bots:automation' }) {
    const cleanGroupId = String(groupId ?? '').trim();
    const bot = botsStore.getBot(botId);
    if (!cleanGroupId || !bot) {
      throw Object.assign(new Error('Invalid group or bot for automation'), { code: 'invalid_argument' });
    }
    const admissionPermit = beginAdmission(`dsh-bots:group-automation:${cleanGroupId}`);
    let sessionId;
    try {
      sessionId = await enqueueGroupOp(cleanGroupId, async () => {
        const group = groupsStore.getGroup(cleanGroupId);
        if (!group) throw Object.assign(new Error(`Group not found: ${cleanGroupId}`), { code: 'not_found' });
        return ensureMemberSession(group, bot, String(threadId ?? ''));
      });
    } finally {
      admissionPermit.release();
    }
    const turn = await sessionRuntime.runSingleTurn(sessionId, prompt, {
      timeoutMs: 120_000,
      botId: bot.id,
      isBackground: true,
      sourceKind,
      source: { kind: sourceKind, automationId: automation?.id ?? null, groupId: cleanGroupId, triggerKind },
    });
    const rawReply = String(turn?.reply ?? '').trim();
    const ok = Boolean(turn?.ok);
    const normalized = normalizeQuietDelivery(rawReply);
    const cleanReply = normalized.text.trim();
    const quiet = ok && (isStrictlyQuietResult(rawReply) || !cleanReply);
    if (ok && !quiet && cleanReply) {
      await postAutomationResult({ groupId: cleanGroupId, threadId, botId: bot.id, automation, text: cleanReply });
    }
    return { ...turn, sessionId };
  }

  /**
   * Locate the owner message backing a pending delivery record.
   * @param {string} groupId
   * @param {string} threadId
   * @param {any} pending
   */
  function findPendingOwnerMessage(groupId, threadId, pending) {
    const ctx = pending.context ?? {};
    const direct = ctx.messageId
      ? findMessageById(groupId, threadId, ctx.messageId)
      : groupsStore.getMessageByOperation(pending.operationId);
    if (direct) return direct;
    const page = groupsStore.readMessages(groupId, { threadId, limit: 80 });
    return page.messages.find((/** @type {any} */ m) => (
      (m.turns ?? []).some((/** @type {any} */ t) => t.operationId === pending.operationId)
    )) ?? null;
  }

  /**
   * Sweep dead turns across all threads of one group.
   * @param {any} group
   * @param {Set<string>} pendingIds
   */
  function sweepGroupDeadTurns(group, pendingIds) {
    const threads = Array.isArray(group.threads) && group.threads.length > 0
      ? group.threads.map((/** @type {any} */ t) => t.id ?? '')
      : [''];
    const pendingMessageIds = new Set(
      groupsStore.listPending(group.id).map((/** @type {any} */ p) => p.context?.messageId).filter(Boolean),
    );
    const activeExecs = listActivePlanExecutions();
    let cleaned = 0;
    for (const tid of threads) {
      const page = groupsStore.readMessages(group.id, { threadId: tid, limit: 80 });
      cleaned += sweepDeadTurnsInMessages(groupsStore, page.messages, activeTurns, pendingIds, {
        activePlanExecutions: activeExecs,
        pendingMessageIds,
      });
    }
    return cleaned;
  }

  const { resumePending, inspectActiveWork } = createGroupsResumer({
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
  });

  /** @param {string | Record<string, any>} [params] */
  function stop(params = {}) {
    const rawParams = typeof params === 'string' ? { groupId: params } : (params ?? {});
    const groupId = String(rawParams.groupId ?? rawParams.id ?? '').trim();
    if (!groupId) throw Object.assign(new Error('groupId is required'), { code: 'invalid_argument' });
    const botId = rawParams.botId ? String(rawParams.botId).trim() : null;
    const explicitThreadId = rawParams.threadId !== undefined && rawParams.threadId !== null
      ? String(rawParams.threadId)
      : null;
    return enqueueGroupOp(groupId, async () => {
      const seq = Number.isInteger(rawParams.sequence)
        ? rawParams.sequence
        : (typeof groupsStore.getLatestSequence === 'function'
          ? groupsStore.getLatestSequence(groupId, explicitThreadId)
          : (groupsStore.readMessages(groupId, { threadId: explicitThreadId ?? '', limit: 1 }).messages.at(-1)?.sequence ?? 0));
      const updated = groupsStore.setStoppedThrough(groupId, { botId, sequence: seq });
      if (botId) groupsStore.clearPendingForBot(groupId, botId);
      else for (const p of groupsStore.listPending(groupId)) groupsStore.deletePending(p.operationId);
      const cancelledSessionIds = await cancelActiveTurnsForGroup(groupId, botId);
      advanceStoppedPlanGates({
        groupsStore, groupId, botId, seq, groupRecord: updated, explicitThreadId,
        fallbackCoordId: resolveStoredCoordinatorId(updated) || '',
        activePlanExecutions: listActivePlanExecutions(),
      });
      eventBus.emit({ kinds: ['groups'] });
      return { ok: true, group: enrichGroup(updated), stoppedThrough: seq, cancelledSessionIds };
    });
  }

  return {
    list, create, update, renameGroup, delete: remove, reorder, read, newThread, send,
    approveGroupPlan, approvePlan: approveGroupPlan, stop, resumePending, inspectActiveWork,
    postAutomationResult, runAutomationInGroup,
    /** @param {{ groupId: string, deliveryId: string, senderBotId: string, targetBotId: string, targetEpoch: number, payload?: any, payloadDigest?: string }} cmd @param {number} [now] */
    submitCrossHostDelivery: (cmd, now) => submitCrossHostGroupDelivery(db, cmd, now),
    /** @param {string} groupId */
    listCrossHostDeliveries: (groupId) => listCrossHostGroupDeliveries(db, groupId),
  };
}
