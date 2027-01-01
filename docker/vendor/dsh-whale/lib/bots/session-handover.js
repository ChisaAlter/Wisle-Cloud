/**
 * Side-chat handover to Home Chat, worker stop/delete cleanup, quiet-tab
 * background chat auto-closing, and Home/side chat reset orchestration.
 */
import crypto from 'node:crypto';
import { eventText, trimTo } from '../shared.js';
import { isClosedStatus } from './items-validation.js';

export const ACTIVE_LIVE_STATES = new Set(['working', 'permission', 'monitoring']);

/** @param {any} event */
function interactionIdOf(event) {
  const raw = event?.data?.id ?? event?.data?.requestId ?? null;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : '';
}

/** @param {any} event @param {{ state: string, preview: string | null, pendingPermissionIds?: Set<string> | null }} prev @param {boolean} asked */
function nextPermissionState(event, prev, asked) {
  const id = interactionIdOf(event);
  const nextIds = new Set(prev.pendingPermissionIds ?? []);
  if (asked) {
    if (id) nextIds.add(id);
    return { state: 'permission', preview: prev.preview, pendingPermissionIds: nextIds.size > 0 ? nextIds : null };
  }
  if (id && nextIds.size > 0) nextIds.delete(id);
  else nextIds.clear();
  return {
    state: nextIds.size > 0 ? 'permission' : 'working',
    preview: prev.preview,
    pendingPermissionIds: nextIds.size > 0 ? nextIds : null,
  };
}

/** @param {any} event @param {{ state: string, preview: string | null, pendingPermissionIds?: Set<string> | null }} prev */
export function nextLiveStateFromEvent(event, prev) {
  const type = event?.type;
  if (type === 'turn/start') return { state: 'working', preview: prev.preview, pendingPermissionIds: null };
  if (type === 'approval/asked' || type === 'user-questions/asked') return nextPermissionState(event, prev, true);
  if (type === 'approval/decided' || type === 'user-questions/answered') return nextPermissionState(event, prev, false);
  if ((type === 'step/start' || type === 'step/end') && prev.state === 'permission') {
    return { state: 'working', preview: prev.preview, pendingPermissionIds: null };
  }
  if (type === 'assistant/message') {
    const text = eventText(event).trim();
    return {
      state: prev.state,
      preview: text ? trimTo(text.replace(/\s+/gu, ' '), 180) : prev.preview,
      pendingPermissionIds: prev.pendingPermissionIds ?? null,
    };
  }
  if (type === 'turn/end') {
    const kind = event?.data?.reason?.kind;
    const state = kind === 'error' ? 'failed' : (kind === 'aborted' ? 'interrupted' : 'idle');
    return { state, preview: prev.preview, pendingPermissionIds: null };
  }
  return null;
}

/** @param {string} state @param {any} chat @param {number} now */
export function liveUpdatedAtForState(state, chat, now) {
  if (state === 'failed' || state === 'interrupted') {
    return Math.max(now, (Number(chat?.seenAt) || 0) + 1);
  }
  return now;
}

/** @param {{ liveBySession: Map<string, any>, botsStore: any, eventBus: any, sessionId: string, nextState?: string }} params */
export function settleActiveLiveSession({ liveBySession, botsStore, eventBus, sessionId, nextState = 'idle' }) {
  const sid = String(sessionId ?? '').trim();
  if (!sid) return false;
  const live = liveBySession.get(sid);
  if (!live || !ACTIVE_LIVE_STATES.has(live.state)) return false;
  const chat = botsStore?.getChat?.(sid) ?? null;
  const botId = live.lastBotId || chat?.botId || null;
  const updatedAt = liveUpdatedAtForState(nextState, chat, Date.now());
  liveBySession.set(sid, { ...live, state: nextState, pendingPermissionIds: null, updatedAt, lastBotId: botId });
  if (botId) eventBus?.emit?.({ botIds: [botId], kinds: ['status', 'chats'] });
  return true;
}

/** @param {{ ctx: any, botsStore: any, eventBus: any, liveBySession: Map<string, any> }} deps */
export function installLiveSessionLifecycleGuards({ ctx, botsStore, eventBus, liveBySession }) {
  if (typeof ctx?.on !== 'function') return () => {};
  const clear = (/** @type {string} */ sid) => {
    settleActiveLiveSession({ liveBySession, botsStore, eventBus, sessionId: sid, nextState: 'idle' });
  };
  const disposers = [
    ctx.on('agent/status', (/** @type {any} */ payload) => {
      if (payload?.status !== 'idle') return;
      clear(String(payload?.agent?.id ?? payload?.agent?.session?.id ?? payload?.sessionId ?? ''));
    }, { global: true }),
    ctx.on('agent/disposed', (/** @type {any} */ payload) => {
      clear(String(payload?.agent?.id ?? payload?.agent?.session?.id ?? payload?.id ?? ''));
    }, { global: true }),
    ctx.on('session/disposed', (/** @type {any} */ session) => {
      clear(String(session?.id ?? session ?? ''));
    }, { global: true }),
  ];
  return () => {
    for (const off of disposers) {
      try { off?.(); } catch { /* Ignore lifecycle guard cleanup error. */ }
    }
  };
}

const freshSignal = () => new AbortController().signal;

/** @param {any} chat @param {any} work @param {string} sid @param {any} matchedChat */
function chatMatchesStopTarget(chat, work, sid, matchedChat) {
  if (chat.kind !== 'worker') return false;
  if (sid && chat.sessionId === sid) return true;
  if (matchedChat && chat.sessionId === matchedChat.sessionId) return true;
  if (!work) return false;
  return chat.dispatchId === work.dispatchId
    || chat.workId === work.id
    || chat.taskId === work.taskId
    || chat.sessionId === work.taskId
    || chat.sessionId === work.dispatchId;
}

/** @param {{ db: any, itemsStore: any, botId: string, sessionId: string }} params */
function chatHasOwedMail({ db, itemsStore, botId, sessionId }) {
  if (db) {
    try {
      const row = db.prepare(`
        SELECT 1
        FROM bot_item_events e
        JOIN bot_items i ON i.uid = e.item_uid
        WHERE i.owner_bot_id = ?
          AND e.mail = 'owed'
          AND (i.chat_id = ? OR json_extract(e.data, '$.askedInConversation') = ?)
        LIMIT 1
      `).get(botId, sessionId, sessionId);
      return Boolean(row);
    } catch {
      // Fall through to itemsStore owedMail scan.
    }
  }
  if (typeof itemsStore?.owedMail === 'function') {
    const batches = itemsStore.owedMail(0) ?? [];
    return batches.some((/** @type {any} */ g) => g.ownerBotId === botId && (
      g.chatId === sessionId
      || (Array.isArray(g.events) && g.events.some((/** @type {any} */ ev) => ev?.data?.askedInConversation === sessionId))
    ));
  }
  return false;
}

/** @param {any} workStore @param {string} botId */
function collectOpenWorkRefs(workStore, botId) {
  const allOpenWork = workStore.listWork({ botId, openOnly: true, limit: 200 });
  /** @type {Set<string>} */
  const refs = new Set();
  for (const w of allOpenWork) {
    if (w.id) refs.add(String(w.id));
    if (w.dispatchId) refs.add(String(w.dispatchId));
    if (w.taskId) refs.add(String(w.taskId));
  }
  return refs;
}

/** @param {any} itemsStore @param {Set<string>} openWorkRefs @param {string} botId @param {string} sid */
function loadChatItemsAndWorkerStatus(itemsStore, openWorkRefs, botId, sid) {
  const chatItems = itemsStore?.list?.({
    ownerBotId: botId,
    chatId: sid,
    openOnly: false,
    includeClosed: true,
    limit: 200,
  })?.items ?? [];

  let hasLiveItemWorker = false;
  if (chatItems.length > 0 && typeof itemsStore?.linkedDispatchRefs === 'function') {
    const refsMap = itemsStore.linkedDispatchRefs(chatItems.map((/** @type {any} */ it) => it.uid));
    for (const refs of Object.values(refsMap)) {
      if (Array.isArray(refs) && refs.some((r) => openWorkRefs.has(String(r)))) {
        hasLiveItemWorker = true;
        break;
      }
    }
  }
  return { chatItems, hasLiveItemWorker };
}

/**
 * @param {any} chat
 * @param {any[]} chatItems
 * @param {any} live
 * @param {number} now
 * @param {number} quietMs
 * @returns {'task' | 'quiet' | null}
 */
function classifyQuietCloseReason(chat, chatItems, live, now, quietMs) {
  if (chatItems.length > 0 && chatItems.every((/** @type {any} */ it) => isClosedStatus(it.status))) {
    return 'task';
  }
  const lastActiveAt = Math.max(
    Number(chat.updatedAt ?? 0),
    Number(chat.createdAt ?? 0),
    Number(chat.seenAt ?? 0),
    Number(live?.updatedAt ?? 0),
  );
  return lastActiveAt > 0 && (now - lastActiveAt) >= quietMs ? 'quiet' : null;
}

/**
 * @param {{
 *   ctx?: any, db?: any, botsStore: any, itemsStore?: any, workStore: any, eventBus: any,
 *   liveBySession: Map<string, { state: string, updatedAt: number, preview: string | null, lastBotId: string | null }>,
 *   startingSessions: Set<string>,
 *   inFlightTurns: Map<string, Set<{ abort: () => void }>>,
 *   controllerOf: () => any,
 *   requireBot: (botId: string) => any,
 *   cancelSession: (sessionId: string) => Promise<any>,
 *   openHomeChat?: ((botId: string, opts?: any) => Promise<any>) | null,
 *   resolveLiveAgent: (ctx: any, controller: any, sessionId: string) => Promise<any>,
 *   buildInternalUserMessage: (text: string, source: Record<string, any>, contentParts?: any[] | null) => Promise<any>,
 * }} deps
 */
export function createSessionHandoverOps(deps) {
  const {
    ctx = null, db = null, botsStore, itemsStore = null, workStore, eventBus,
    liveBySession, startingSessions, inFlightTurns, controllerOf, requireBot,
    cancelSession, openHomeChat = null, resolveLiveAgent, buildInternalUserMessage,
  } = deps;
  /** @type {Set<string>} */
  const openTabSessionIds = new Set();

  /** @param {Iterable<string>} ids */
  function setOpenTabSessionIds(ids) {
    openTabSessionIds.clear();
    if (!ids) return [];
    for (const id of ids) {
      const clean = typeof id === 'string' ? id.trim() : '';
      if (clean) openTabSessionIds.add(clean);
    }
    return [...openTabSessionIds];
  }

  function getOpenTabSessionIds() {
    return [...openTabSessionIds];
  }

  /** @param {string} botId @param {string} wid @param {string} sid */
  function resolveWorkForStop(botId, wid, sid) {
    const direct = wid ? (workStore.getWorkById(wid) ?? workStore.getWorkByDispatch(wid)) : null;
    if (direct && direct.botId === botId) return { work: direct, matchedChat: null };

    const lookupSid = sid || wid;
    const chat = lookupSid ? botsStore.getChat(lookupSid) : null;
    const ownedChat = chat && chat.botId === botId ? chat : null;
    if (ownedChat) {
      const fromChat = (ownedChat.workId ? workStore.getWorkById(ownedChat.workId) : null)
        ?? (ownedChat.dispatchId ? workStore.getWorkByDispatch(ownedChat.dispatchId) : null);
      if (fromChat && fromChat.botId === botId) return { work: fromChat, matchedChat: ownedChat };
    }

    const allWork = workStore.listWork({ botId, limit: 200 });
    const matched = allWork.find((/** @type {any} */ w) => (
      w.taskId === wid
      || (lookupSid && (w.taskId === lookupSid || w.dispatchId === lookupSid || w.id === lookupSid))
      || (ownedChat?.taskId && w.taskId === ownedChat.taskId)
    )) ?? null;
    return { work: matched, matchedChat: ownedChat };
  }

  /** @param {string} botId @param {any} work @param {string} sid @param {any} matchedChat @param {number} now */
  async function cancelMatchedWorkerSessions(botId, work, sid, matchedChat, now) {
    /** @type {string[]} */
    const cancelledSessionIds = [];
    /** @type {Set<string>} */
    const seenSessions = new Set();

    const chats = botsStore.listChats(botId, { includeClosed: true });
    for (const chat of chats) {
      if (!chatMatchesStopTarget(chat, work, sid, matchedChat)) continue;
      seenSessions.add(chat.sessionId);
      await cancelSession(chat.sessionId);
      cancelledSessionIds.push(chat.sessionId);
      if (!chat.closedAt) botsStore.closeChat(chat.sessionId, now);
    }

    for (const extraSid of [sid, work?.taskId].filter(Boolean)) {
      if (!seenSessions.has(extraSid) && inFlightTurns.has(extraSid)) {
        await cancelSession(extraSid);
        cancelledSessionIds.push(extraSid);
      }
    }
    return cancelledSessionIds;
  }

  /** @param {string} botId @param {string} workId @param {{ sessionId?: string | null }} [options] */
  async function stopWork(botId, workId, options = {}) {
    const bot = requireBot(botId);
    const wid = String(workId ?? '').trim();
    const sid = String(options?.sessionId ?? '').trim();
    if (!wid && !sid) {
      throw Object.assign(new Error('workId or sessionId is required'), { code: 'invalid_argument' });
    }
    const { work, matchedChat } = resolveWorkForStop(bot.id, wid, sid);
    if (!work && (!matchedChat || matchedChat.kind !== 'worker')) {
      throw Object.assign(new Error(`Work not found: ${wid || sid}`), { code: 'not_found' });
    }

    const now = Date.now();
    const cancelledSessionIds = await cancelMatchedWorkerSessions(bot.id, work, sid, matchedChat, now);
    const closedWork = !work
      ? null
      : (work.closedAt ? work : (workStore.closeWork(work.id, { reason: 'owner_reset', now }) ?? workStore.getWorkById(work.id) ?? work));

    eventBus.emit({ botIds: [bot.id], kinds: ['workers', 'chats', 'status'] });
    return {
      ok: true, stopped: true, botId: bot.id, workId: work?.id ?? null,
      dispatchId: work?.dispatchId ?? null, cancelledSessionIds, work: closedWork,
    };
  }

  /** @param {any} bot @param {{ toSessionId?: string | null }} options */
  async function resolveHandoverTargetSid(bot, options) {
    let targetSid = String(options?.toSessionId ?? bot.chatSessionId ?? '').trim();
    if (!targetSid && typeof openHomeChat === 'function') {
      const opened = await openHomeChat(bot.id, { createIfMissing: true });
      targetSid = String(opened?.sessionId ?? '').trim();
    }
    if (!targetSid) {
      throw Object.assign(new Error(`Bot ${bot.id} has no target Home Chat session`), { code: 'home_chat_unavailable' });
    }
    return targetSid;
  }

  /** @param {{ targetSid: string, fromSid: string, noticeText: string, reason: string, workRes: any, itemRes: any, now: number }} params */
  async function writeAndDeliverHandoverNotice({ targetSid, fromSid, noticeText, reason, workRes, itemRes, now }) {
    const homeChat = botsStore.getChat?.(targetSid) ?? null;
    const noticeEntry = {
      at: now,
      fromSessionId: fromSid,
      reason,
      movedWorksCount: workRes.movedWorksCount,
      movedItemsCount: itemRes.movedItemsCount,
      movedAutomationsCount: workRes.movedAutomationsCount,
      movedMailEvents: itemRes.movedMailEvents,
      text: noticeText,
    };
    if (homeChat) {
      const prevNotices = Array.isArray(homeChat.handoverNotices) ? homeChat.handoverNotices : [];
      botsStore.upsertChat({
        ...homeChat,
        lastHandoverNotice: noticeEntry,
        handoverNotices: [...prevNotices, noticeEntry].slice(-20),
        updatedAt: now,
      }, now);
    }

    const controller = controllerOf();
    const promptText = `[Wisle: Handover] ${noticeText} (from=${fromSid}, workers=${workRes.movedWorksCount}, items=${itemRes.movedItemsCount}, automations=${workRes.movedAutomationsCount}, mail=${itemRes.movedMailEvents})`;
    try {
      const liveAgent = await resolveLiveAgent(ctx, controller, targetSid);
      if (liveAgent) {
        const msg = await buildInternalUserMessage(promptText, {
          kind: 'dsh-bots:handover', form: 'notice', fromSessionId: fromSid, toSessionId: targetSid,
        });
        await Promise.resolve(liveAgent.followup(msg));
      } else if (typeof controller?.prompt === 'function') {
        await controller.prompt({
          requestId: `bot-handover-${crypto.randomUUID()}`,
          sessionId: targetSid,
          mode: 'queue',
          source: { kind: 'dsh-bots:handover', form: 'notice', fromSessionId: fromSid },
          content: [{ type: 'text', text: promptText }],
        }, freshSignal()).catch(() => null);
      }
    } catch {
      // Best-effort Home Chat notification delivery; DB state is already committed.
    }
  }

  /**
   * Atomically hand over active `bot_work`, open `bot_items.chat_id`, `bot_automations` chat bindings,
   * and undelivered `owed` mail from a side/previous chat session back to the Bot's Home Chat
   * (or an explicit `toSessionId`), writing a handover notice without killing in-flight workers.
   * @param {string} botId
   * @param {string} fromSessionId
   * @param {{ toSessionId?: string | null, reason?: string, noticeText?: string, alwaysNotify?: boolean, now?: number }} [options]
   */
  async function handOverBotChatToHome(botId, fromSessionId, options = {}) {
    const bot = requireBot(botId);
    const fromSid = String(fromSessionId ?? '').trim();
    if (!fromSid) {
      throw Object.assign(new Error('fromSessionId is required'), { code: 'invalid_argument' });
    }
    const now = Number.isFinite(options?.now) ? Number(options.now) : Date.now();
    const targetSid = await resolveHandoverTargetSid(bot, options);
    if (fromSid === targetSid) {
      return {
        ok: true, skipped: true, botId: bot.id, fromSessionId: fromSid, toSessionId: targetSid,
        movedWorksCount: 0, movedWorkIds: [], movedAutomationsCount: 0, movedAutomationIds: [],
        movedItemsCount: 0, itemUids: [], movedMailEvents: 0, noticeWritten: false,
      };
    }

    const runAtomic = () => ({
      workRes: typeof workStore?.rehomeChatBindings === 'function'
        ? workStore.rehomeChatBindings(bot.id, fromSid, targetSid, now)
        : { movedWorksCount: 0, movedWorkIds: [], movedAutomationsCount: 0, movedAutomationIds: [] },
      itemRes: typeof itemsStore?.rehomeChatItems === 'function'
        ? itemsStore.rehomeChatItems(bot.id, fromSid, targetSid, now)
        : { movedItemsCount: 0, itemUids: [], movedMailEvents: 0 },
    });
    const { workRes, itemRes } = typeof workStore?.withTransaction === 'function'
      ? workStore.withTransaction(runAtomic)
      : runAtomic();

    const totalMoved = workRes.movedWorksCount
      + workRes.movedAutomationsCount
      + itemRes.movedItemsCount
      + itemRes.movedMailEvents;

    let noticeWritten = false;
    const noticeText = String(options?.noticeText ?? '').trim() || '进行中的任务和待跟进任务已移交至主会话。';
    if (totalMoved > 0 || options?.alwaysNotify === true) {
      await writeAndDeliverHandoverNotice({
        targetSid, fromSid, noticeText, reason: options?.reason ?? 'handover', workRes, itemRes, now,
      });
      noticeWritten = true;
    }

    eventBus.emit({ botIds: [bot.id], kinds: ['chats', 'workers', 'items', 'automations', 'status'] });
    return {
      ok: true, skipped: false, botId: bot.id, fromSessionId: fromSid, toSessionId: targetSid,
      ...workRes, ...itemRes, noticeWritten, ...(noticeWritten ? { noticeText } : {}),
    };
  }

  /** @param {any} bot @param {string} sid @param {any} chat @param {{ forceStopWorkers?: boolean }} options @param {number} now */
  async function handleWorkersOnDeleteChat(bot, sid, chat, options, now) {
    if (options?.forceStopWorkers === true) {
      const chatWorkers = workStore.listChatWorkersByBot(bot.id, { chatIds: [sid], openOnly: true }).get(sid) ?? [];
      for (const w of chatWorkers) {
        await stopWork(bot.id, w.id).catch(() => null);
      }
      const ownWorkRef = chat.workId ?? chat.dispatchId ?? null;
      if (ownWorkRef) await stopWork(bot.id, ownWorkRef, { sessionId: sid }).catch(() => null);
      return null;
    }
    if (chat.kind === 'worker' && options?.forceStopWorkers !== false) {
      const ownWorkRef = chat.workId ?? chat.dispatchId ?? sid;
      if (ownWorkRef) await stopWork(bot.id, ownWorkRef, { sessionId: sid }).catch(() => null);
    }
    if (bot.chatSessionId || typeof openHomeChat === 'function') {
      return handOverBotChatToHome(bot.id, sid, { reason: 'chat_deleted', now }).catch(() => null);
    }
    return null;
  }

  /** @param {string} botId @param {string} sessionId @param {{ forceStopWorkers?: boolean }} [options] */
  async function deleteChat(botId, sessionId, options = {}) {
    const bot = requireBot(botId);
    const sid = String(sessionId ?? '').trim();
    if (!sid) {
      throw Object.assign(new Error('sessionId is required'), { code: 'invalid_argument' });
    }
    if (bot.chatSessionId && bot.chatSessionId === sid) {
      throw Object.assign(
        new Error('Cannot delete the active Home Chat. Reset Home Chat first if you want a fresh conversation.'),
        { code: 'cannot_delete_home_chat' },
      );
    }
    const chat = botsStore.getChat(sid);
    if (!chat || chat.botId !== bot.id) {
      throw Object.assign(new Error(`Chat not found: ${sid}`), { code: 'not_found' });
    }

    const now = Date.now();
    const handover = await handleWorkersOnDeleteChat(bot, sid, chat, options, now);
    await cancelSession(sid);

    liveBySession.delete(sid);
    startingSessions.delete(sid);
    openTabSessionIds.delete(sid);
    try { workStore.deleteActsFor?.(sid); } catch { /* Best-effort acts_for cleanup. */ }

    const controller = controllerOf();
    if (typeof controller?.delete === 'function') {
      await controller.delete({ sessionId: sid }, freshSignal()).catch(() => null);
    } else if (typeof controller?.close === 'function') {
      await controller.close({ sessionId: sid }, freshSignal()).catch(() => null);
    }

    botsStore.deleteChat(sid);
    eventBus.emit({ botIds: [bot.id], kinds: ['chats', 'workers', 'items', 'automations', 'status'] });
    return {
      ok: true, deleted: true, botId: bot.id, sessionId: sid, deletedAt: now,
      ...(handover ? { handover } : {}),
    };
  }

  /** @param {{ bot: any, chat: any, protectedTabs: Set<string>, openWorkersByChat: Map<string, any[]>, openWorkRefs: Set<string> }} params */
  function isChatBlockedFromQuietClose({ bot, chat, protectedTabs, openWorkersByChat, openWorkRefs }) {
    const sid = chat.sessionId;
    if (chat.closedAt || bot.chatSessionId === sid) return true;
    if (chat.kind === 'home' || chat.origin === 'home' || chat.kind === 'group' || chat.origin === 'group') return true;
    if (protectedTabs.has(sid) || inFlightTurns.has(sid) || startingSessions.has(sid)) return true;

    const live = liveBySession.get(sid);
    if (live && ['working', 'monitoring', 'permission', 'blocked', 'waiting'].includes(live.state)) return true;
    if ((openWorkersByChat.get(sid) ?? []).length > 0) return true;
    if (chat.kind === 'worker') {
      const ownRef = chat.workId ?? chat.dispatchId ?? chat.taskId ?? null;
      if (ownRef && openWorkRefs.has(String(ownRef))) return true;
    }
    return chatHasOwedMail({ db, itemsStore, botId: bot.id, sessionId: sid });
  }

  /** @param {any} bot @param {any} chat @param {'task' | 'quiet'} closeReason @param {number} now @param {any} controller */
  async function closeSingleQuietChat(bot, chat, closeReason, now, controller) {
    const sid = chat.sessionId;
    if (closeReason === 'quiet' && (bot.chatSessionId || typeof openHomeChat === 'function')) {
      await handOverBotChatToHome(bot.id, sid, { reason: 'quiet_auto_close', now }).catch(() => null);
    }
    // Preserve transcript files and DB history; never invoke controller.delete or botsStore.deleteChat.
    botsStore.upsertChat({
      ...chat, closeReason, autoClosedAt: now, closedAt: now, updatedAt: now,
    }, now);
    botsStore.closeChat(sid, now);
    liveBySession.delete(sid);
    startingSessions.delete(sid);
    if (typeof controller?.close === 'function') {
      await controller.close({ sessionId: sid }, freshSignal()).catch(() => null);
    }
    return { botId: bot.id, sessionId: sid, reason: closeReason };
  }

  /** @param {any} bot @param {Set<string>} protectedTabs @param {number} now @param {number} quietMs @param {any} controller */
  async function sweepBotQuietChats(bot, protectedTabs, now, quietMs, controller) {
    const chats = botsStore.listChats(bot.id, { includeClosed: false });
    if (chats.length === 0) return [];
    const openWorkersByChat = workStore.listChatWorkersByBot(bot.id, {
      chatIds: chats.map((/** @type {any} */ c) => c.sessionId),
      openOnly: true,
    });
    const openWorkRefs = collectOpenWorkRefs(workStore, bot.id);
    /** @type {Array<{ botId: string, sessionId: string, reason: 'task' | 'quiet' }>} */
    const closedForBot = [];

    for (const chat of chats) {
      if (isChatBlockedFromQuietClose({ bot, chat, protectedTabs, openWorkersByChat, openWorkRefs })) continue;
      const { chatItems, hasLiveItemWorker } = loadChatItemsAndWorkerStatus(
        itemsStore, openWorkRefs, bot.id, chat.sessionId,
      );
      if (hasLiveItemWorker) continue;
      const closeReason = classifyQuietCloseReason(
        chat, chatItems, liveBySession.get(chat.sessionId), now, quietMs,
      );
      if (!closeReason) continue;
      closedForBot.push(await closeSingleQuietChat(bot, chat, closeReason, now, controller));
    }
    return closedForBot;
  }

  /**
   * Auto-close background side-chats (preserving transcripts/history) when either:
   * - `reason = 'task'`: linked items are all `done`/`canceled`, no owed mail, no open workers, and off-screen/idle
   * - `reason = 'quiet'`: inactive for >= `quietMs` (default 7 days)
   * Always skips Home Chat, multi-bot group sessions, live sessions, and open Harness `SessionTabBar` tabs.
   * @param {{ now?: number, quietMs?: number, botId?: string | null, openTabSessionIds?: string[] | null, sessionIds?: string[] | null, syncOnly?: boolean }} [options]
   */
  async function sweepQuietChats(options = {}) {
    const now = Number.isFinite(options?.now) ? Number(options.now) : Date.now();
    const quietMs = Number.isFinite(options?.quietMs) && Number(options.quietMs) > 0
      ? Number(options.quietMs)
      : 7 * 86_400_000;
    const incomingTabs = Array.isArray(options?.openTabSessionIds)
      ? options.openTabSessionIds
      : (Array.isArray(options?.sessionIds) ? options.sessionIds : null);
    if (incomingTabs !== null) setOpenTabSessionIds(incomingTabs);
    if (options?.syncOnly === true) {
      return { ok: true, synced: true, closedCount: 0, closed: [], openTabSessionIds: getOpenTabSessionIds() };
    }

    const protectedTabs = new Set(openTabSessionIds);
    const bots = options?.botId ? [requireBot(options.botId)] : botsStore.listBots();
    const controller = controllerOf();
    /** @type {Array<{ botId: string, sessionId: string, reason: 'task' | 'quiet' }>} */
    const closed = [];
    /** @type {Set<string>} */
    const affectedBots = new Set();

    for (const bot of bots) {
      const botClosed = await sweepBotQuietChats(bot, protectedTabs, now, quietMs, controller);
      if (botClosed.length > 0) {
        closed.push(...botClosed);
        affectedBots.add(bot.id);
      }
    }

    if (affectedBots.size > 0) {
      eventBus.emit({ botIds: [...affectedBots], kinds: ['chats', 'status'] });
    }
    return {
      ok: true, closedCount: closed.length, closed, openTabSessionIds: getOpenTabSessionIds(),
    };
  }

  return {
    stopWork,
    handOverBotChatToHome,
    deleteChat,
    sweepQuietChats,
    setOpenTabSessionIds,
    getOpenTabSessionIds,
  };
}

/**
 * Create `resetHomeChat` for `session-runtime.js`, handing over active side/home
 * bindings cleanly unless `forceStopWorkers: true`.
 * @param {{
 *   botsStore: any, workStore: any, eventBus: any,
 *   liveBySession?: Map<string, any> | null,
 *   requireBot: (botId: string) => any,
 *   ensureControllerSession: (input: any) => Promise<any>,
 *   homeDirFor: (bot: any) => string,
 *   stopWork: (botId: string, workId: string, opts?: any) => Promise<any>,
 *   cancelSession: (sessionId: string) => Promise<any>,
 *   startSideChat: (botId: string, opts?: any) => Promise<any>,
 *   handOverBotChatToHome: (botId: string, fromSessionId: string, opts?: any) => Promise<any>,
 *   botOwnerHome: string,
 * }} deps
 */
export function createResetHomeChatHelper(deps) {
  const {
    botsStore, workStore, eventBus, liveBySession = null, requireBot, ensureControllerSession,
    homeDirFor, stopWork, cancelSession, startSideChat, handOverBotChatToHome, botOwnerHome,
  } = deps;

  /** @param {string} botId @param {string} sessionId */
  async function stopChatOpenWorkers(botId, sessionId) {
    const chatWorkers = workStore.listChatWorkersByBot(botId, { chatIds: [sessionId], openOnly: true }).get(sessionId) ?? [];
    for (const w of chatWorkers) {
      await stopWork(botId, w.id).catch(() => null);
    }
  }

  /** @param {any} bot @param {string} requestedSideId @param {{ forceStopWorkers?: boolean }} options @param {number} now */
  async function resetSideChatSession(bot, requestedSideId, options, now) {
    const sideChat = botsStore.getChat(requestedSideId);
    if (!sideChat || sideChat.botId !== bot.id) {
      throw Object.assign(new Error(`Chat not found: ${requestedSideId}`), { code: 'not_found' });
    }
    let handover = null;
    if (options?.forceStopWorkers === true) {
      await stopChatOpenWorkers(bot.id, requestedSideId);
    } else if (bot.chatSessionId) {
      handover = await handOverBotChatToHome(bot.id, requestedSideId, { reason: 'chat_reset', now }).catch(() => null);
    }
    await cancelSession(requestedSideId);
    liveBySession?.delete?.(requestedSideId);
    botsStore.closeChat(requestedSideId, now);
    /** @type {any} */
    const restarted = await startSideChat(bot.id, {
      title: sideChat.title || `${bot.name} · 支线会话`,
      kind: sideChat.kind === 'worker' ? 'side' : sideChat.kind,
      origin: sideChat.origin === 'home' ? 'side' : sideChat.origin,
    });
    if (!restarted?.ok) {
      return {
        ok: false, botId: bot.id, sessionId: null, previousSessionId: requestedSideId,
        error: restarted?.error, ...(restarted?.refusal ? { refusal: restarted.refusal } : {}),
      };
    }
    return {
      ok: true, botId: bot.id, sessionId: restarted.sessionId, previousSessionId: requestedSideId,
      ...(handover ? { handover } : {}),
    };
  }

  /** @param {string} botId @param {{ sessionId?: string, forceStopWorkers?: boolean }} [options] */
  return async function resetHomeChat(botId, options = {}) {
    const bot = requireBot(botId);
    const now = Date.now();
    const requestedSideId = typeof options?.sessionId === 'string' ? options.sessionId.trim() : '';
    if (requestedSideId && requestedSideId !== bot.chatSessionId) {
      return resetSideChatSession(bot, requestedSideId, options, now);
    }

    const previousSessionId = bot.chatSessionId || null;
    const requestedSessionId = `bot-home-${bot.id.slice(0, 8)}-${crypto.randomUUID().slice(0, 8)}`;
    const ensured = await ensureControllerSession({
      sessionId: requestedSessionId, cwd: homeDirFor(bot), title: bot.name,
      owner: botOwnerHome, launch: bot.launch, permissionMode: bot.permissionMode, botId: bot.id,
    });
    if (!ensured.ok) {
      return {
        ok: false, botId: bot.id, sessionId: null, previousSessionId,
        error: ensured.error, ...(ensured.refusal ? { refusal: ensured.refusal } : {}),
      };
    }
    const nextSessionId = ensured.sessionId || requestedSessionId;
    botsStore.upsertChat({
      sessionId: nextSessionId, botId: bot.id, kind: 'home', origin: 'home',
      title: '主会话', createdAt: now, updatedAt: now,
    }, now);
    let handover = null;
    if (previousSessionId && previousSessionId !== nextSessionId) {
      await cancelSession(previousSessionId);
      if (options?.forceStopWorkers === true) {
        await stopChatOpenWorkers(bot.id, previousSessionId);
      } else {
        handover = await handOverBotChatToHome(bot.id, previousSessionId, {
          toSessionId: nextSessionId, reason: 'home_reset', now,
        }).catch(() => null);
      }
      liveBySession?.delete?.(previousSessionId);
      botsStore.closeChat(previousSessionId, now);
    }
    botsStore.updateBot(bot.id, { chatSessionId: nextSessionId }, now);
    eventBus.emit({ botIds: [bot.id], kinds: ['chats', 'bot'] });
    return {
      ok: true, botId: bot.id, sessionId: nextSessionId, previousSessionId,
      ...(handover ? { handover } : {}),
    };
  };
}
