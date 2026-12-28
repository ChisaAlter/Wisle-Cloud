import path from 'node:path';
import { assertFolderOwnedByBot, botsRootDir, sha256Hex } from './fs-home.js';
import { computeBotStateDigest, verifyBotDomainState, WhaleDomainCodecError } from './whale-domain-codec.js';

/** @param {unknown} condition @param {string} [code] */
function requireState(condition, code = 'BOT_STATE_INVALID') {
  if (!condition) throw new WhaleDomainCodecError(code, 'Bot placement verification failed');
}

/** Expose only scoped placement operations. Neither the runtime nor its database leaves Whale.
 * @param {{ensureRuntimeAsync: () => Promise<any>}} lazy */
export function createWhalePlacement(lazy) {
  async function getRuntime() {
    const rt = await lazy.ensureRuntimeAsync();
    requireState(rt, 'BOT_RUNTIME_UNAVAILABLE');
    return rt;
  }
  return {
    /** @param {string} sessionId */
    async ownsSession(sessionId) {
      const { botsStore, workStore } = await getRuntime();
      return Boolean(botsStore.getBotByChatSessionId(sessionId) || botsStore.getChat(sessionId)
        || workStore.getWorkByDispatch(sessionId));
    },
    /** @param {string} id */
    async source(id) {
      const rt = await getRuntime();
      const bot = rt.botsStore.getBot(id);
      requireState(bot?.chatSessionId);
      return { sessionId: bot.chatSessionId, epoch: rt.fencing.getBotPlacementMeta(id).placementEpoch };
    },
    /** @param {string} id @param {string} op @param {number} epoch @param {string} sessionId */
    async freeze(id, op, epoch, sessionId) {
      const rt = await getRuntime();
      rt.fencing.freezeBotForSwitch(id, op, epoch, Date.now());
      requireState(!rt.workStore.listAutomations({ botId: id, enabledOnly: true }).length,
        'ACTIVE_AUTOMATION_BLOCKED');
      const state = await rt.whaleDomainCodec.sealBotDomainState({ botId: id, sourceEpoch: epoch });
      requireState(state.botRecord.chatSessionId === sessionId);
      const botRecord = { ...state.botRecord, writableDirs: [], skillProjects: [], handedPairedWorkspaces: [] };
      const domain = { ...state, botRecord };
      domain.botStateDigest = computeBotStateDigest(domain);
      verifyBotDomainState(domain, id);
      return domain;
    },
    /** @param {string} id @param {string} op @param {number} epoch */
    async unfreeze(id, op, epoch) {
      const { fencing } = await getRuntime();
      const current = fencing.getBotPlacementFence(id);
      if (!current || (!current.frozenOperationId && !current.retired)) return;
      requireState(fencing.unfreezeBotIfAborted(id, op, epoch, Date.now()).unfrozen, 'PLACEMENT_STALE');
    },
    /** @param {any} req @param {number} epoch */
    async retire(req, epoch) {
      const rt = await getRuntime();
      const { entityId: id, opId, serverEpoch } = req;
      const old = rt.fencing.getBotPlacementFence(id);
      requireState(old?.frozenOperationId === opId && serverEpoch > epoch, 'PLACEMENT_STALE');
      if (old.retired && old.leaseEpoch === serverEpoch) return;
      rt.fencing.retireBotAfterSwitch(id, opId, serverEpoch, {
        activeHostKind: 'cloud-sandbox', activeHostId: 'cloud:' + req.v1Receipt.spaceId,
        targetInstanceId: req.ownerNodeId, now: Date.now(),
      });
      rt.eventBus.emit({ botIds: [id], kinds: ['bot', 'chats', 'status'] });
    },
    /** @param {string} id @param {any} domain */
    async verify(id, domain) {
      const rt = await getRuntime();
      verifyBotDomainState(domain, id);
      assertFolderOwnedByBot(path.join(botsRootDir(rt.dshHome), domain.folder), id);
      const prior = rt.botsStore.getBot(id);
      requireState(!prior || (prior.folder === domain.folder && rt.fencing.getBotPlacementFence(id)?.retired),
        'PLACEMENT_CONFLICT');
    },
    /** @param {any} req @param {any} domain */
    async activate(req, domain) {
      const rt = await getRuntime();
      const result = await rt.whaleDomainCodec.hydrateBotDomainState({
        botId: req.entityId, whaleDomain: domain, preallocatedHomeSessionId: req.rawSessionId,
        targetHost: { kind: 'local', instanceId: req.ownerNodeId, hostId: 'local', leaseEpoch: req.serverEpoch },
        rootDigest: req.v1Receipt?.rootDigest,
      });
      requireState(result.ok && result.homeSessionId === req.rawSessionId &&
        result.filesHydrated === domain.files.length && result.workItemsHydrated === domain.workItems.length);
      rt.eventBus.emit({ botIds: [req.entityId], kinds: ['bot', 'chats', 'items', 'status'] });
    },
    fork: forkBotDomain,
  };
}

/** Create an independent identity; no job, contact, external chat or incoming hook is re-enabled.
 * @param {any} req @param {string} sessionId */
function forkBotDomain(req, sessionId) {
  const source = req.snapshot.teammate;
  verifyBotDomainState(source, req.sourceEntityId);
  const botId = req.newEntityId;
  const folder = 'fork-' + sha256Hex(botId).slice(0, 16);
  const name = req.displayName || source.name + ' (fork)';
  const homeLogicalChatId = 'home:' + botId;
  const botRecord = {
    ...source.botRecord, id: botId, folder, name, chatSessionId: sessionId,
    paused: true, firstRun: false, members: [], projectId: null,
  };
  const copy = { ...source, botId, folder, name, botRecord, homeLogicalChatId, sourceEpoch: 1,
    chats: [{ kind: 'home', sessionId, botId, hostRawSessionId: sessionId, logicalChatId: homeLogicalChatId }] };
  for (const field of ['workItems', 'itemEvents', 'itemReviews', 'itemLinks', 'itemDependencies']) {
    copy[field] = source[field].map((/** @type {any} */ row) => {
      const next = { ...row };
      if (next.owner_bot_id) next.owner_bot_id = botId;
      if (next.chat_id) next.chat_id = sessionId;
      for (const key of ['uid', 'item_uid', 'parent_uid', 'prerequisite_uid', 'review_uid', 'accepted_review_uid']) {
        if (next[key]) next[key] = sha256Hex(botId + '-' + next[key]).slice(0, 32);
      }
      return next;
    });
  }
  copy.botStateDigest = computeBotStateDigest(copy);
  return copy;
}
