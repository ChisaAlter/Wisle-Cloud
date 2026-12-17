/**
 * Member turn execution, duration timing (`startedAt`, `finishedAt`, `durationMs`),
 * Plan-Gate step timing sync, and quiet internal wake marking for `groups-service.js`.
 */
import { isStoppedAt } from './groups-store.js';
import {
  buildGroupTurnPrompt,
  normalizeGroupTurnOutcome,
  shouldMarkQuietWake,
  updateMessageTurn,
} from './groups-handoff.js';
import { formatImageLines, normalizeGroupImages } from './groups-plan-gate.js';

/** @param {unknown} value */
const cleanStr = (value) => (typeof value === 'string' && value.trim() ? value.trim() : '');

/** @param {any} rawImages */
export function normalizeInputImages(rawImages) {
  if (!Array.isArray(rawImages)) return [];
  const coerced = rawImages.map((img) => {
    if (!img || typeof img !== 'object' || img.dataUrl || img.path || img.url) return img;
    const data = typeof img.data === 'string' ? img.data.replace(/\s+/gu, '') : '';
    const mt = cleanStr(img.mediaType ?? img.mimeType);
    return data && mt ? { ...img, mimeType: mt, dataUrl: `data:${mt};base64,${data}` } : img;
  });
  return normalizeGroupImages(coerced);
}

/** @param {Record<string, any>} params @param {any} message @param {any} groupsStore */
export function annotateWakeMessageIfNeeded(params, message, groupsStore) {
  const isWakeMeta = Boolean(
    params.wake || params.internalWake || params.readOnly || params.quietWake
    || params.source === 'wake' || params.kind === 'wake',
  );
  if (!isWakeMeta || !message?.id) return message;
  const tagged = groupsStore.updateMessage(message.id, (/** @type {any} */ msg) => {
    const nextMsg = {
      ...msg,
      ...(params.wake ? { wake: true } : {}),
      ...(params.internalWake ? { internalWake: true } : {}),
      ...(params.readOnly ? { readOnly: true } : {}),
      ...(params.source !== undefined ? { source: params.source } : {}),
      ...(params.kind !== undefined ? { kind: params.kind } : {}),
    };
    if (params.quietWake === true || shouldMarkQuietWake(nextMsg)) {
      nextMsg.quietWake = true;
    }
    return nextMsg;
  });
  return tagged ?? message;
}

/**
 * Create member-turn execution & persistence operations bound to a groups runtime instance.
 * @param {{
 *   botsStore: any,
 *   groupsStore: any,
 *   sessionRuntime: any,
 *   eventBus: any,
 *   logger?: any,
 *   activeTurns: Map<string, { operationId: string, groupId: string, botId: string, sessionId: string, messageId: string, rootSequence: number, startedAt?: number }>,
 *   finishStoppedMemberTurn: (messageId: string, operationId: string, botId: string) => any,
 *   scheduleMentionHandoffs: (args: any) => Promise<any[]>,
 * }} deps
 */
export function createGroupTurnDriver(deps) {
  const {
    botsStore,
    groupsStore,
    sessionRuntime,
    eventBus,
    logger,
    activeTurns,
    finishStoppedMemberTurn,
    scheduleMentionHandoffs,
  } = deps;

  /** @param {{ operationId: string, groupId: string, botId: string, sessionId: string, ownerMessage: any, prompt: string, images?: any[] }} ctx */
  async function executeTrackedGroupTurn({ operationId, groupId, botId, sessionId, ownerMessage, prompt, images = [] }) {
    const startedAt = Date.now();
    activeTurns.set(operationId, {
      operationId,
      groupId,
      botId,
      sessionId,
      messageId: ownerMessage.id,
      rootSequence: ownerMessage.sequence,
      startedAt,
    });
    updateMessageTurn(groupsStore, ownerMessage.id, operationId, (t) => ({
      ...t,
      startedAt: Number.isFinite(t.startedAt) ? t.startedAt : startedAt,
    }));
    try {
      const turnOpts = images.length > 0
        ? { timeoutMs: 120_000, botId, images, sourceKind: 'dsh-bots:group', source: { kind: 'dsh-bots:group', groupId, operationId } }
        : { timeoutMs: 120_000, botId, sourceKind: 'dsh-bots:group', source: { kind: 'dsh-bots:group', groupId, operationId } };
      const turn = await sessionRuntime.runSingleTurn(sessionId, prompt, turnOpts);
      return { ...(turn && typeof turn === 'object' ? turn : {}), startedAt };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error), reply: '', startedAt };
    } finally {
      activeTurns.delete(operationId);
    }
  }

  /** @param {any} groupNow @param {any} bot @param {any} ownerMessage @param {string} quotedHistory @param {{ triggerText?: string | null, authorName?: string | null, handoff?: any, customPrompt?: string | null }} opts */
  function buildMemberReplyInput(groupNow, bot, ownerMessage, quotedHistory, { triggerText, authorName, handoff, customPrompt }) {
    const teammateNames = (groupNow.botIds ?? [])
      .filter((/** @type {string} */ id) => id !== bot.id)
      .map((/** @type {string} */ id) => botsStore.getBot(id)?.name)
      .filter(Boolean);
    const images = normalizeInputImages(ownerMessage.images);
    if (customPrompt) return { prompt: customPrompt, images };
    const basePrompt = buildGroupTurnPrompt({
      groupName: groupNow.name ?? groupNow.id,
      botName: bot.name,
      teammateNames,
      quotedHistory,
      authorName: authorName ?? ownerMessage.authorName ?? 'Owner',
      messageText: triggerText ?? ownerMessage.text ?? '',
      handoff,
    });
    const imgLine = formatImageLines(images);
    return { prompt: imgLine ? `${basePrompt}\n${imgLine}` : basePrompt, images };
  }

  /** @param {string} groupId @param {any} ownerMessage @param {any} bot @param {string} operationId @param {any} outcome */
  function persistMemberOutcome(groupId, ownerMessage, bot, operationId, outcome) {
    const finishedAt = Date.now();
    groupsStore.updateMessage(ownerMessage.id, (/** @type {any} */ msg) => {
      let resolvedStartedAt = Number.isFinite(outcome.startedAt) ? outcome.startedAt : finishedAt;
      let resolvedDurationMs = 0;
      const nextTurns = (msg.turns ?? []).map((/** @type {any} */ t) => {
        if (t.operationId !== operationId) return t;
        resolvedStartedAt = Number.isFinite(t.startedAt) ? t.startedAt : resolvedStartedAt;
        resolvedDurationMs = Math.max(0, finishedAt - resolvedStartedAt);
        return {
          ...t,
          status: outcome.status,
          reply: outcome.reply,
          error: outcome.error,
          startedAt: resolvedStartedAt,
          finishedAt,
          durationMs: resolvedDurationMs,
        };
      });
      const nextPlanGate = msg.planGate && Array.isArray(msg.planGate.steps)
        ? {
          ...msg.planGate,
          steps: msg.planGate.steps.map((/** @type {any} */ step) => (
            step.operationId === operationId
              ? { ...step, startedAt: resolvedStartedAt, finishedAt, durationMs: resolvedDurationMs }
              : step
          )),
        }
        : msg.planGate;
      const nextMsg = {
        ...msg,
        turns: nextTurns,
        ...(nextPlanGate ? { planGate: nextPlanGate } : {}),
      };
      if (shouldMarkQuietWake(nextMsg)) nextMsg.quietWake = true;
      return nextMsg;
    });
    if (outcome.status === 'done' && outcome.cleanReply) {
      groupsStore.updateSidebarLatest(groupId, {
        authorName: bot.name, text: outcome.cleanReply, at: finishedAt, sequence: ownerMessage.sequence, tie: 1,
      });
    } else if (outcome.status === 'error') {
      logger?.warn?.(`[dsh-bots:groups] turn ${operationId} failed:`, outcome.error);
    }
    eventBus.emit({ kinds: ['groups'] });
  }

  /** @param {Record<string, any>} args @returns {Promise<any>} */
  async function driveMemberReply({
    groupId, threadId = '', ownerMessage, bot, sessionId, operationId, quotedHistory,
    triggerText = null, authorName = null, handoff = null, customPrompt = null, enableHandoff = true,
    deletePendingOnComplete = true,
  }) {
    const groupNow = groupsStore.getGroup(groupId);
    if (!groupNow || isStoppedAt(groupNow, bot.id, ownerMessage.sequence)) {
      if (deletePendingOnComplete) groupsStore.deletePending(operationId);
      return finishStoppedMemberTurn(ownerMessage.id, operationId, bot.id);
    }
    const { prompt, images } = buildMemberReplyInput(groupNow, bot, ownerMessage, quotedHistory, { triggerText, authorName, handoff, customPrompt });
    const turn = await executeTrackedGroupTurn({ operationId, groupId, botId: bot.id, sessionId, ownerMessage, prompt, images });

    const latestGroup = groupsStore.getGroup(groupId);
    if (!latestGroup || isStoppedAt(latestGroup, bot.id, ownerMessage.sequence)) {
      if (deletePendingOnComplete) groupsStore.deletePending(operationId);
      return finishStoppedMemberTurn(ownerMessage.id, operationId, bot.id);
    }
    const outcome = { ...normalizeGroupTurnOutcome(turn), startedAt: turn?.startedAt };
    persistMemberOutcome(groupId, ownerMessage, bot, operationId, outcome);
    if (deletePendingOnComplete) groupsStore.deletePending(operationId);

    const handoffs = enableHandoff && outcome.status === 'done' && outcome.cleanReply
      ? await scheduleMentionHandoffs({ groupId, threadId, ownerMessage, senderBot: bot, sourceOperationId: operationId, cleanReply: outcome.cleanReply })
      : [];
    return { botId: bot.id, status: outcome.status, reply: outcome.cleanReply, error: outcome.error, handoffs };
  }

  return {
    driveMemberReply,
    executeTrackedGroupTurn,
    persistMemberOutcome,
  };
}
