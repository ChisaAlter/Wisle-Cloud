/**
 * IM Group Room Bridge for `BotsRuntime`.
 *
 * Registers the process-level `botGroupBridge` (`Symbol.for('whaleisle.dsh-im.bot-group-bridge')`)
 * so `dsh-im` forwards inbound messages for group-bound routes to `groupsService.send`,
 * streams member replies and `@MemberName` handoff dividers back to IM, and sends
 * Coordinator Plan-Gate approval cards when a plan enters `awaiting_approval`.
 */
import { resolveRawImOutboundBridge } from './im-needs-you.js';
import { assertBotLeaseActive } from './fencing-guard.js';

const BOT_GROUP_BRIDGE_SYMBOL = Symbol.for('whaleisle.dsh-im.bot-group-bridge');
const MAX_ORIGIN_ENTRIES = 500;

/** @param {unknown} value */
function cleanStr(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {string} groupId @param {string} messageId */
export function planGateOriginKey(groupId, messageId) {
  return `${cleanStr(groupId)}:${cleanStr(messageId)}`;
}

/**
 * Format completed group turns (including `@MemberName` handoff turns) into
 * readable IM reply segments with handoff dividers.
 * @param {any} message
 * @returns {Array<{ botId: string, botName: string, text: string, isHandoff: boolean, depth: number }>}
 */
export function collectGroupReplySegments(message) {
  const turns = Array.isArray(message?.turns) ? message.turns : [];
  /** @type {Array<{ botId: string, botName: string, text: string, isHandoff: boolean, depth: number }>} */
  const segments = [];
  for (const turn of turns) {
    if (!turn || typeof turn !== 'object') continue;
    // Skip Phase 1 coordinator planning raw JSON turns when a planGate card will be sent.
    if (turn.phase === 'plan' && message?.planGate?.status === 'awaiting_approval') continue;
    const reply = cleanStr(turn.reply);
    if (!reply) continue;
    const isHandoff = Boolean(turn.handoffFromBotId || (Number(turn.handoffDepth) || 0) > 0);
    const botName = cleanStr(turn.botName) || cleanStr(turn.botId) || 'Bot';
    segments.push({
      botId: cleanStr(turn.botId),
      botName,
      text: reply,
      isHandoff,
      depth: Number(turn.handoffDepth) || 0,
    });
  }
  return segments;
}

/**
 * Format reply segments into a single or multi-part IM message stream with
 * clear handoff dividers.
 * @param {Array<{ botId: string, botName: string, text: string, isHandoff: boolean, depth: number }>} segments
 * @returns {string[]}
 */
export function formatGroupReplyMessages(segments) {
  return segments.map((seg) => (
    seg.isHandoff
      ? `——— ↳ @${seg.botName} ———\n${seg.text}`
      : `**${seg.botName}**:\n${seg.text}`
  ));
}

/** @param {Record<string, any>} payload */
function parseInboundGroupPayload(payload) {
  const groupId = cleanStr(payload.groupId);
  const text = cleanStr(payload.text);
  const images = Array.isArray(payload.images) ? payload.images : [];
  if (!groupId || (!text && images.length === 0)) return null;
  return {
    groupId,
    channel: cleanStr(payload.channel).toLowerCase(),
    accountId: cleanStr(payload.accountId) || null,
    targetId: cleanStr(payload.targetId || payload.chatId),
    threadId: cleanStr(payload.threadId),
    text,
    images,
    authorName: cleanStr(payload.authorName) || 'Owner',
    messageId: cleanStr(payload.messageId) || undefined,
    replyTo: cleanStr(payload.replyTo) || undefined,
  };
}

/** @param {any} payload @param {any} outbound @param {{ channel: string, accountId: string | null, targetId: string, replyTo?: string }} target */
function resolveTextDeliverer(payload, outbound, { channel, accountId, targetId, replyTo }) {
  if (typeof payload.deliverText === 'function') return payload.deliverText;
  if (outbound && typeof outbound.deliverReply === 'function' && channel && targetId) {
    return (/** @type {string} */ chunk) => outbound.deliverReply({ channel, accountId, targetId, text: chunk, replyTo });
  }
  return null;
}

/** @param {any} msg @param {((text: string) => Promise<any>) | null} deliverTextFn */
async function deliverFormattedGroupReplies(msg, deliverTextFn) {
  const formattedReplies = formatGroupReplyMessages(collectGroupReplySegments(msg));
  const deliveredReplies = [];
  for (const replyText of formattedReplies) {
    const res = deliverTextFn ? await deliverTextFn(replyText) : null;
    deliveredReplies.push({ text: replyText, result: res ?? null });
  }
  return { formattedReplies, deliveredReplies };
}

/**
 * @param {{
 *   msg: any,
 *   groupName: string,
 *   parsed: NonNullable<ReturnType<typeof parseInboundGroupPayload>>,
 *   outbound: any,
 *   deliverCard: unknown,
 *   deliverTextFn: ((text: string) => Promise<any>) | null,
 *   rememberPlanGateOrigin: (key: string, origin: any) => void,
 * }} params
 */
async function dispatchAwaitingPlanGateCard({ msg, groupName, parsed, outbound, deliverCard, deliverTextFn, rememberPlanGateOrigin }) {
  if (msg?.planGate?.status !== 'awaiting_approval') return null;
  const { groupId, channel, accountId, targetId, replyTo, threadId } = parsed;
  rememberPlanGateOrigin(planGateOriginKey(groupId, msg.id), { channel, accountId, targetId, replyTo, threadId });

  const planPayload = {
    groupId,
    groupName,
    messageId: msg.id,
    threadId: msg.threadId ?? threadId,
    steps: Array.isArray(msg.planGate.steps) ? msg.planGate.steps : [],
    summary: cleanStr(msg.planGate.planText) || '',
    channel,
    accountId,
    targetId,
    replyTo,
  };

  if (outbound && typeof outbound.sendPlanGateCard === 'function' && channel && targetId) {
    return outbound.sendPlanGateCard(planPayload);
  }
  if (typeof deliverCard === 'function' && outbound && typeof outbound.buildPlanGateCardPayload === 'function') {
    return deliverCard(outbound.buildPlanGateCardPayload(planPayload));
  }
  if (deliverTextFn) {
    const stepLines = planPayload.steps.map((/** @type {any} */ s, /** @type {number} */ i) => `${i + 1}. ${s.botName || s.botId}: ${s.task}`);
    return deliverTextFn([`[Coordinator Plan · ${groupName}]`, ...stepLines].join('\n'));
  }
  return null;
}

/**
 * Mount the process-level `botGroupBridge` for a `BotsRuntime` instance.
 * @param {{
 *   ctx?: any,
 *   explicitOutboundBridge?: any,
 *   getRuntime: () => any,
 * }} params
 */
export function bindImGroupBridge({ ctx = null, explicitOutboundBridge = null, getRuntime }) {
  /** @type {Map<string, { channel: string, accountId: string | null, targetId: string, replyTo?: string, threadId: string, createdAt: number }>} */
  const planGateOrigins = new Map();

  /** @param {string} key @param {any} origin */
  function rememberPlanGateOrigin(key, origin) {
    if (!key || !origin) return;
    planGateOrigins.set(key, {
      channel: cleanStr(origin.channel).toLowerCase(),
      accountId: cleanStr(origin.accountId) || null,
      targetId: cleanStr(origin.targetId || origin.chatId),
      ...(cleanStr(origin.replyTo) ? { replyTo: cleanStr(origin.replyTo) } : {}),
      threadId: cleanStr(origin.threadId),
      createdAt: Date.now(),
    });
    while (planGateOrigins.size > MAX_ORIGIN_ENTRIES) {
      const oldest = planGateOrigins.keys().next().value;
      if (oldest === undefined) break;
      planGateOrigins.delete(oldest);
    }
  }

  /** @param {string} groupId @param {string} messageId */
  function getPlanGateOrigin(groupId, messageId) {
    return planGateOrigins.get(planGateOriginKey(groupId, messageId)) ?? null;
  }

  /**
   * Forward an inbound IM message for a group-bound route into `groupsService.send`,
   * deliver member replies / handoff dividers, and emit a Coordinator Plan-Gate card
   * when `planGate.status === 'awaiting_approval'`.
   * @param {Record<string, any>} payload
   */
  async function handleInboundMessage(payload = {}) {
    const rt = getRuntime();
    if (!rt || rt.isClosed?.()) {
      return { ok: false, handled: false, code: 'runtime_unavailable', error: 'Bots runtime is unavailable.' };
    }
    const parsed = parseInboundGroupPayload(payload);
    if (!parsed) {
      return { ok: false, handled: false, code: 'invalid_argument', error: 'groupId and message text/images are required.' };
    }

    const sendRes = await rt.groupsService.send({
      groupId: parsed.groupId,
      threadId: parsed.threadId,
      text: parsed.text,
      images: parsed.images,
      authorName: parsed.authorName,
      ...(parsed.messageId ? { messageId: parsed.messageId } : {}),
      waitForReplies: true,
    });

    const group = rt.groupsStore?.getGroup?.(parsed.groupId) ?? null;
    const groupName = cleanStr(group?.name) || parsed.groupId;
    const msg = sendRes?.message ?? null;
    const outbound = resolveRawImOutboundBridge({ explicitBridge: explicitOutboundBridge, ctx });
    const deliverTextFn = resolveTextDeliverer(payload, outbound, parsed);

    const { formattedReplies, deliveredReplies } = await deliverFormattedGroupReplies(msg, deliverTextFn);
    const planGateCardResult = await dispatchAwaitingPlanGateCard({
      msg,
      groupName,
      parsed,
      outbound,
      deliverCard: payload.deliverCard,
      deliverTextFn,
      rememberPlanGateOrigin,
    });

    return {
      ok: true,
      handled: true,
      groupId: parsed.groupId,
      groupName,
      messageId: msg?.id ?? null,
      deduplicated: Boolean(sendRes?.deduplicated),
      replies: formattedReplies,
      deliveredReplies,
      planGateStatus: msg?.planGate?.status ?? null,
      planGateCardResult,
    };
  }

  const bridge = Object.freeze({
    handleInboundMessage,
    rememberPlanGateOrigin,
    getPlanGateOrigin,
  });

  const store = /** @type {Record<symbol, any>} */ (globalThis);
  const previous = store[BOT_GROUP_BRIDGE_SYMBOL] ?? null;
  store[BOT_GROUP_BRIDGE_SYMBOL] = bridge;
  if (ctx && typeof ctx === 'object') {
    try {
      if (typeof ctx.provide === 'function') ctx.provide('botGroupBridge', bridge);
      else if (typeof ctx.set === 'function') ctx.set('botGroupBridge', bridge);
      else ctx.botGroupBridge = bridge;
    } catch {
      // Cordis proxy may disallow undeclared properties; global symbol still holds bridge.
    }
  }

  return {
    bridge,
    dispose() {
      if (store[BOT_GROUP_BRIDGE_SYMBOL] === bridge) {
        if (previous) store[BOT_GROUP_BRIDGE_SYMBOL] = previous;
        else delete store[BOT_GROUP_BRIDGE_SYMBOL];
      }
      planGateOrigins.clear();
    },
  };
}

/**
 * Bind both the IM Needs You action handler and the IM Group Room bridge for a BotsRuntime.
 * @param {{
 *   skip: boolean,
 *   ctx: any,
 *   explicitOutboundBridge: any,
 *   getRuntime: () => any,
 *   bindActionHandler: (params: { ctx: any, explicitBridge: any, getRuntime: () => any }) => () => void,
 * }} params
 */
export function bindRuntimeImBridges({ skip, ctx, explicitOutboundBridge, getRuntime, bindActionHandler }) {
  if (skip) return { groupBridge: null, dispose: () => {} };
  const disposeAction = bindActionHandler({ ctx, explicitBridge: explicitOutboundBridge, getRuntime });
  const groupBinding = bindImGroupBridge({ ctx, explicitOutboundBridge, getRuntime });
  return {
    groupBridge: groupBinding.bridge,
    dispose() {
      try { disposeAction(); } catch { /* Best-effort IM action teardown. */ }
      try { groupBinding.dispose(); } catch { /* Best-effort IM group bridge teardown. */ }
    },
  };
}

/**
 * Create a lazy IM outbound bridge facade that dynamically resolves
 * `dsh-im`'s registered bridge via `Symbol.for('whaleisle.dsh-im.bot-outbound-bridge')`
 * (or `ctx`/`options`), adapting `deliverReply` for `sendText`/`deliver` consumers
 * and enforcing local `assertBotLeaseActive` fencing before any outbound dispatch.
 * @param {{ explicitBridge?: any, ctx?: any, db?: any, getRuntime?: (() => any) | null }} params
 */
export function createLazyImOutboundBridge({ explicitBridge = null, ctx = null, db = null, getRuntime = null }) {
  const resolveRaw = () => resolveRawImOutboundBridge({ explicitBridge, ctx });

  /** @param {any} payload */
  const enforceLeaseFence = (payload) => {
    const activeDb = db ?? (typeof getRuntime === 'function' ? getRuntime()?.db : null);
    const botId = cleanStr(payload?.botId);
    if (!activeDb || !botId) return;
    const expectedEpoch = payload?.leaseEpoch ?? payload?.expectedEpoch;
    assertBotLeaseActive(activeDb, botId, expectedEpoch);
  };

  /** @param {any} raw */
  const adaptSend = (raw) => {
    if (!raw || typeof raw !== 'object') return undefined;
    if (typeof raw.sendText === 'function') {
      return (/** @type {any} */ payload) => {
        enforceLeaseFence(payload);
        return raw.sendText(payload);
      };
    }
    if (typeof raw.deliver === 'function') {
      return (/** @type {any} */ payload) => {
        enforceLeaseFence(payload);
        return raw.deliver(payload);
      };
    }
    if (typeof raw.deliverReply === 'function') {
      return (/** @type {any} */ payload) => {
        enforceLeaseFence(payload);
        return raw.deliverReply({
          botId: payload?.botId,
          channel: payload?.channel,
          accountId: payload?.accountId,
          targetId: payload?.targetId ?? payload?.chatId ?? payload?.sessionId ?? '',
          text: payload?.text,
          card: payload?.card,
          ...(payload?.leaveThread ? { leaveThread: true } : {}),
          replyTo: payload?.replyTo ?? payload?.replyToMessageId,
          signal: payload?.signal,
        });
      };
    }
    return undefined;
  };

  /** @param {any} raw @param {'deliverReply' | 'sendNeedsYouCard' | 'sendPlanGateCard'} method */
  const wrapMethod = (raw, method) => {
    if (typeof raw?.[method] !== 'function') return undefined;
    return (/** @type {any} */ payload, /** @type {any[]} */ ...rest) => {
      enforceLeaseFence(payload);
      return raw[method](payload, ...rest);
    };
  };

  return {
    get current() { return resolveRaw(); },
    get sendText() { return adaptSend(resolveRaw()); },
    get deliver() { return adaptSend(resolveRaw()); },
    get deliverReply() { return wrapMethod(resolveRaw(), 'deliverReply'); },
    get sendNeedsYouCard() { return wrapMethod(resolveRaw(), 'sendNeedsYouCard'); },
    get sendPlanGateCard() { return wrapMethod(resolveRaw(), 'sendPlanGateCard'); },
  };
}
