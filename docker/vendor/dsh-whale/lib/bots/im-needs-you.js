/**
 * IM Outbound Bridge resolution and Needs You card callback handling for `BotsRuntime`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { botItemSnoozePresets } from '../../src/shared/bot-items.js';
import { executePlanGateAction } from './im-plan-gate.js';

const IM_OUTBOUND_BRIDGE_SYMBOL = Symbol.for('whaleisle.dsh-im.bot-outbound-bridge');
const IM_OUTBOUND_BRIDGE_LISTENERS_SYMBOL = Symbol.for('whaleisle.dsh-im.bot-outbound-bridge.listeners');
const SUPPORTED_IM_CHANNELS = new Set([
  'feishu',
  'wecom',
  'dingtalk',
  'telegram',
  'discord',
  'slack',
  'qq',
  'weixin',
  'whatsapp',
]);
const PRIVATE_CHAT_TYPES = new Set(['private', 'direct', 'dm', 'p2p']);

/** @param {any} ctx @param {string} key */
function readCtxService(ctx, key) {
  if (!ctx || typeof ctx !== 'object') return null;
  try {
    return typeof ctx.get === 'function' ? (ctx.get(key) ?? null) : (ctx[key] ?? null);
  } catch {
    return null;
  }
}

/** @param {{ explicitBridge?: any, ctx?: any }} [params] */
export function resolveRawImOutboundBridge({ explicitBridge = null, ctx = null } = {}) {
  return (
    explicitBridge
    ?? readCtxService(ctx, 'botOutboundBridge')
    ?? readCtxService(ctx, 'dshImOutboundBridge')
    ?? /** @type {Record<symbol, any>} */ (globalThis)[IM_OUTBOUND_BRIDGE_SYMBOL]
    ?? null
  );
}

/** @param {any} event */
function parseActionKind(event) {
  const action = String(event?.action ?? '').trim().toLowerCase();
  const kind = String(event?.kind ?? '').trim().toLowerCase();
  if (action === 'needs_you_approve' || kind === 'approve') return 'needs_you_approve';
  if (action === 'needs_you_snooze' || kind === 'snooze') return 'needs_you_snooze';
  if (action === 'needs_you_answer' || kind === 'answer') return 'needs_you_answer';
  if (action === 'plan_gate_approve' || kind === 'plan_approve') return 'plan_gate_approve';
  if (action === 'plan_gate_reject' || kind === 'plan_reject') return 'plan_gate_reject';
  return null;
}

const MAX_DEDUP_ENTRIES = 1_000;
/** @type {WeakMap<object, Map<string, any>>} */
const runtimeDedupCaches = new WeakMap();

/** @param {object} rt */
function getDedupCache(rt) {
  let cache = runtimeDedupCaches.get(rt);
  if (!cache) {
    cache = new Map();
    runtimeDedupCaches.set(rt, cache);
  }
  return cache;
}

/** @param {Map<string, any>} cache @param {string} key @param {any} value */
function recordDedupResult(cache, key, value) {
  cache.set(key, value);
  while (cache.size > MAX_DEDUP_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
}

/** @param {string} action @param {any} event */
function buildDedupKey(action, event) {
  const msgId = String(event?.eventId ?? event?.messageId ?? '').trim();
  if (!msgId) return '';
  const target = String(event?.groupId ?? event?.itemUid ?? '').trim();
  const planMsgId = String(event?.planMessageId ?? event?.groupMessageId ?? '').trim();
  return `${action}:${msgId}:${target}:${planMsgId}`;
}

/** @param {any} rt @param {any} item @param {{ kind: 'owner', device: string }} actor */
function snoozeNeedsYouItem(rt, item, actor) {
  const now = Date.now();
  const presetAt = botItemSnoozePresets(now)?.[0]?.at;
  const until = Number.isInteger(presetAt) && presetAt > now ? presetAt : now + 3 * 60 * 60 * 1000;
  rt.itemsStore.ownerSnooze({ items: [{ uid: item.uid }], until }, actor, now);
  rt.eventBus?.emit({ botIds: [item.ownerBotId], kinds: ['items'] });
  return {
    ok: true,
    handled: true,
    action: 'needs_you_snooze',
    kind: 'snooze',
    itemUid: item.uid,
    status: item.status,
    snoozedUntil: until,
  };
}

/** @param {any} rt */
function triggerApproveOwedMail(rt) {
  const fn = rt.hasCustomWakeBot
    ? rt.mailReconciler?.reconcileOwedMail
    : rt.sessionRuntime?.sendOwedMail;
  if (typeof fn !== 'function') return;
  void Promise.resolve()
    .then(() => (rt.isClosed?.() ? null : fn()))
    .catch((error) => { rt.onError?.(error, { phase: 'im_needs_you_approve' }); });
}

/** @param {any} rt @param {any} item @param {{ kind: 'owner', device: string }} actor @param {any} event */
function approveNeedsYouItem(rt, item, actor, event) {
  const reqId = event?.messageId ? `im-approve:${String(event.messageId)}` : undefined;
  if (item.status === 'needs_you') {
    if (item.questionEvent) {
      rt.itemsStore.ownerComment(
        item.uid,
        { text: 'Owner approved via IM card.', ...(reqId ? { requestId: reqId } : {}) },
        actor,
      );
    }
    const current = rt.itemsStore.get(item.uid);
    if (current?.status === 'needs_you') {
      rt.itemsStore.ownerStatus([item.uid], { status: 'working', note: 'Owner approved via IM card.' }, actor);
    }
  } else if (item.status === 'planned') {
    rt.itemsStore.ownerStatus([item.uid], { status: 'working', note: 'Owner approved via IM card.' }, actor);
  }
  const updated = rt.itemsStore.get(item.uid);
  rt.eventBus?.emit({ botIds: [item.ownerBotId], kinds: ['items'] });
  triggerApproveOwedMail(rt);
  return {
    ok: true,
    handled: true,
    action: 'needs_you_approve',
    kind: 'approve',
    itemUid: item.uid,
    status: updated?.status ?? 'working',
  };
}

/** @param {any} rt @param {any} item @param {{ kind: 'owner', device: string }} actor @param {any} event */
function answerNeedsYouItem(rt, item, actor, event) {
  const answerText = String(event?.answerText ?? event?.text ?? '').trim();
  if (!answerText) {
    return {
      ok: false,
      handled: true,
      code: 'invalid_argument',
      error: '请提供回答内容，例如：/answer <code> 你的回复',
    };
  }
  const reqId = event?.messageId ? `im-answer:${String(event.messageId)}` : undefined;
  rt.itemsStore.ownerComment(
    item.uid,
    { text: answerText, ...(reqId ? { requestId: reqId } : {}) },
    actor,
  );
  const current = rt.itemsStore.get(item.uid);
  if (current?.status === 'needs_you') {
    rt.itemsStore.ownerStatus([item.uid], { status: 'working', note: 'Owner answered via IM.' }, actor);
  }
  const updated = rt.itemsStore.get(item.uid);
  rt.eventBus?.emit({ botIds: [item.ownerBotId], kinds: ['items'] });
  triggerApproveOwedMail(rt);
  return {
    ok: true,
    handled: true,
    action: 'needs_you_answer',
    kind: 'answer',
    itemUid: item.uid,
    answerText,
    status: updated?.status ?? 'working',
  };
}

/** @param {unknown} value */
function cleanNonEmpty(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {string} channel @param {unknown} value */
function canonicalSenderIdForChannel(channel, value) {
  const cleaned = cleanNonEmpty(value);
  if (!cleaned) return '';
  if (cleaned === '*') return '*';
  if (channel === 'whatsapp') {
    const stripped = cleaned.toLowerCase().replace(/^\+/, '');
    const atIndex = stripped.indexOf('@');
    const local = atIndex >= 0 ? stripped.slice(0, atIndex) : stripped;
    const colonIndex = local.indexOf(':');
    return (colonIndex >= 0 ? local.slice(0, colonIndex) : local) || stripped;
  }
  return cleaned;
}

/** @param {string} filePath */
function readJsonFileSafe(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    return { exists: true, error: false, data: parsed && typeof parsed === 'object' ? parsed : null };
  } catch (error) {
    const code = /** @type {any} */ (error)?.code;
    if (code === 'ENOENT') return { exists: false, error: false, data: null };
    return { exists: true, error: true, data: null };
  }
}

/** @param {string} value */
function sha256Hex24(value) {
  return crypto.createHash('sha256').update(value).digest('hex').slice(0, 24);
}

/** @param {string} channel @param {Record<string, any>} entry */
function resolveLegacyBotEntryId(channel, entry) {
  const explicitId = cleanNonEmpty(entry?.botId ?? entry?.id);
  if (explicitId) return explicitId;
  if (channel === 'dingtalk') {
    const clientId = cleanNonEmpty(entry?.clientId);
    if (clientId) return `dt_${sha256Hex24(clientId)}`;
  }
  return '';
}

/** @param {string} channel @param {Record<string, any>} doc @param {string} accountId */
function findLegacyChannelBotConfig(channel, doc, accountId) {
  if (!doc || typeof doc !== 'object') return null;
  if (Array.isArray(doc.bots)) {
    return doc.bots.find((/** @type {any} */ b) => resolveLegacyBotEntryId(channel, b) === accountId) ?? null;
  }
  if (Array.isArray(doc.accounts)) {
    return doc.accounts.find((/** @type {any} */ a) => cleanNonEmpty(a?.botId ?? a?.id ?? a?.accountId) === accountId) ?? null;
  }
  let effectiveTopId = cleanNonEmpty(doc.botId ?? doc.id ?? doc.accountId);
  if (!effectiveTopId && channel === 'feishu') {
    const appId = cleanNonEmpty(doc.appId);
    if (appId) effectiveTopId = `bot_${sha256Hex24(appId)}`;
  } else if (!effectiveTopId && channel === 'dingtalk') {
    const clientId = cleanNonEmpty(doc.clientId);
    if (clientId) effectiveTopId = `dt_${sha256Hex24(clientId)}`;
  }
  return Boolean(effectiveTopId) && effectiveTopId === accountId ? doc : null;
}

/** @param {string} dshHome @param {string} channel @param {string} accountId */
function loadChannelAccountConfig(dshHome, channel, accountId) {
  if (!dshHome) return { exists: false, error: false, botConfig: null };
  const channelConfigPath = path.join(dshHome, 'integrations', `dsh-${channel}`, 'config.json');
  const channelDoc = readJsonFileSafe(channelConfigPath);
  if (channelDoc.error) return { exists: true, error: true, botConfig: null };
  if (!channelDoc.exists || !channelDoc.data) return { exists: false, error: false, botConfig: null };
  return {
    exists: true,
    error: false,
    botConfig: findLegacyChannelBotConfig(channel, channelDoc.data, accountId),
  };
}

/** @param {{ exists: boolean, error: boolean, botConfig: Record<string, any> | null }} channelState */
function validateChannelConfigState(channelState) {
  if (channelState.error) {
    return { ok: false, reason: 'Channel configuration store is unreadable; rejecting Needs You callback.' };
  }
  if (channelState.exists && !channelState.botConfig) {
    return { ok: false, reason: 'IM account does not exist in channel configuration.' };
  }
  if (channelState.botConfig?.deletionPending === true) {
    return { ok: false, reason: 'IM account is pending deletion; rejecting Needs You callback.' };
  }
  return { ok: true, reason: '' };
}

/** @type {Record<string, (config: Record<string, any>) => { raw: unknown[], hadWildcard: boolean }>} */
const LEGACY_OWNER_COLLECTORS = {
  feishu: (config) => ({
    raw: Array.isArray(config.ownerOpenIds) ? [...config.ownerOpenIds] : (config.ownerOpenId ? [config.ownerOpenId] : []),
    hadWildcard: false,
  }),
  weixin: (config) => ({ raw: [config.ownerUserId], hadWildcard: false }),
  qq: (config) => ({ raw: [config.ownerUserOpenid], hadWildcard: false }),
  dingtalk: (config) => {
    const list = Array.isArray(config.approvedSenders) ? config.approvedSenders : [];
    return {
      raw: list.map((/** @type {any} */ entry) => (typeof entry === 'string' ? entry : entry?.staffId)),
      hadWildcard: false,
    };
  },
  telegram: (config) => {
    const mode = cleanNonEmpty(config.accessMode) || 'compatible';
    if (mode === 'private-allowlist' && Array.isArray(config.allowedUsers)) {
      return { raw: config.allowedUsers.map(String), hadWildcard: false };
    }
    return { raw: [], hadWildcard: mode === 'compatible' };
  },
  whatsapp: (config) => {
    const mode = cleanNonEmpty(config.accessMode) || 'self-only';
    if (mode === 'open') return { raw: [], hadWildcard: true };
    if (mode === 'self-only') return { raw: [config.accountJid], hadWildcard: false };
    if (mode === 'private-allowlist' && Array.isArray(config.allowedNumbers)) {
      return { raw: [...config.allowedNumbers], hadWildcard: false };
    }
    return { raw: [], hadWildcard: false };
  },
};

/** @param {string} channel @param {Record<string, any>} config */
function collectLegacyRawOwners(channel, config) {
  const collector = LEGACY_OWNER_COLLECTORS[channel];
  if (collector) return collector(config);
  const raw = Array.isArray(config.allowedSenders)
    ? [...config.allowedSenders]
    : (config.ownerUserId ? [config.ownerUserId] : []);
  return { raw, hadWildcard: false };
}

/** @param {string} channel @param {Record<string, any> | null} botConfig */
function resolveSoleLegacyOwner(channel, botConfig) {
  if (!botConfig || typeof botConfig !== 'object') return null;
  const collected = collectLegacyRawOwners(channel, botConfig);
  if (collected.hadWildcard) return null;
  /** @type {Set<string>} */
  const unique = new Set();
  for (const entry of collected.raw) {
    const comparable = canonicalSenderIdForChannel(channel, entry);
    if (!comparable) continue;
    if (comparable === '*') return null;
    unique.add(comparable);
  }
  return unique.size === 1 ? [...unique][0] : null;
}

/** @param {(params: Record<string, any>) => any} verifier @param {{ channel: string, accountId: string, canonicalSenderId: string }} identity @param {any} event */
function runCustomOwnerVerifier(verifier, identity, event) {
  const res = verifier({
    channel: identity.channel,
    accountId: identity.accountId,
    operatorId: identity.canonicalSenderId,
    canonicalSenderId: identity.canonicalSenderId,
    botId: cleanNonEmpty(event?.botId) || null,
    itemUid: cleanNonEmpty(event?.itemUid) || null,
    chatId: cleanNonEmpty(event?.chatId) || null,
    event,
  });
  if (typeof res === 'boolean') {
    return { decided: true, ok: res, reason: res ? '' : 'IM owner verifier rejected this sender.' };
  }
  const ok = Boolean(res?.ok === true || (res?.authorized === true && res?.role === 'owner'));
  const reason = ok ? '' : (cleanNonEmpty(res?.reason) || 'IM owner verifier rejected this sender.');
  return { decided: true, ok, reason };
}

/** @param {any} lookup @param {{ channel: string, accountId: string, canonicalSenderId: string }} identity @param {any} event */
function runMemberLookupVerifier(lookup, identity, event) {
  const verdict = lookup.lookup({
    channel: identity.channel,
    accountId: identity.accountId,
    canonicalSenderId: identity.canonicalSenderId,
    verifiedByInbound: event?.verifiedOwner === true,
  });
  const ok = Boolean(verdict?.authorized === true && verdict?.role === 'owner');
  const reason = ok ? '' : (cleanNonEmpty(verdict?.reason) || 'Only the paired owner may adjudicate Needs You items.');
  return { decided: true, ok, reason };
}

/** @param {any} rt @param {{ channel: string, accountId: string, canonicalSenderId: string }} identity @param {any} event */
function verifyExplicitOwnerHook(rt, identity, event) {
  if (typeof rt?.verifyImOwner === 'function') {
    return runCustomOwnerVerifier(rt.verifyImOwner, identity, event);
  }
  if (typeof rt?.authorizedMemberLookup?.lookup === 'function') {
    return runMemberLookupVerifier(rt.authorizedMemberLookup, identity, event);
  }
  const liveGate = rt?.singleOwnerGate ?? readCtxService(rt?.ctx, 'singleOwnerGate');
  if (typeof liveGate?.isOwner === 'function') {
    const channelState = loadChannelAccountConfig(cleanNonEmpty(rt?.dshHome), identity.channel, identity.accountId);
    const configCheck = validateChannelConfigState(channelState);
    if (!configCheck.ok) {
      return { decided: true, ok: false, reason: configCheck.reason };
    }
    const ok = liveGate.isOwner({
      channel: identity.channel,
      botId: identity.accountId,
      ...(channelState.botConfig ? { botConfig: channelState.botConfig } : {}),
      senderId: identity.canonicalSenderId,
    }) === true;
    return { decided: true, ok, reason: ok ? '' : 'Single-owner access gate rejected this sender.' };
  }
  return { decided: false, ok: false, reason: '' };
}

/** @param {string} channel @param {string} senderComparable @param {any} record @param {{ exists: boolean, botConfig: Record<string, any> | null }} channelState */
function verifyAccessRecordOwner(channel, senderComparable, record, channelState) {
  if (record.revoked === true) {
    return { decided: true, ok: false, reason: 'Owner pairing for this IM account has been revoked.' };
  }
  if (record.owner && record.owner.source !== 'migrated') {
    const storedOwnerId = canonicalSenderIdForChannel(channel, record.owner.platformUserId);
    const ok = Boolean(storedOwnerId && storedOwnerId !== '*' && storedOwnerId === senderComparable);
    return { decided: true, ok, reason: ok ? '' : 'Sender does not match the paired owner for this IM account.' };
  }
  if (record.owner?.source === 'migrated') {
    const soleOwner = channelState.exists && channelState.botConfig
      ? resolveSoleLegacyOwner(channel, channelState.botConfig)
      : null;
    const ok = Boolean(soleOwner && soleOwner === senderComparable);
    return { decided: true, ok, reason: ok ? '' : 'Migrated owner no longer matches sole legacy owner configuration.' };
  }
  return { decided: false, ok: false, reason: '' };
}

/** @param {string} dshHome @param {{ channel: string, accountId: string, canonicalSenderId: string }} identity */
function verifyPersistedSingleOwner(dshHome, identity) {
  if (!dshHome) {
    return { ok: false, reason: 'Needs You callback cannot verify owner without a configured dshHome.' };
  }
  const senderComparable = canonicalSenderIdForChannel(identity.channel, identity.canonicalSenderId);
  const accessDoc = readJsonFileSafe(path.join(dshHome, 'integrations', 'dsh-im', 'single-owner-access.json'));
  if (accessDoc.error) {
    return { ok: false, reason: 'Single-owner access store is unreadable; rejecting Needs You callback.' };
  }
  const channelState = loadChannelAccountConfig(dshHome, identity.channel, identity.accountId);
  const configCheck = validateChannelConfigState(channelState);
  if (!configCheck.ok) return configCheck;

  const record = accessDoc.data?.bots?.[`${identity.channel}:${identity.accountId}`];
  if (record && typeof record === 'object') {
    const recordVerdict = verifyAccessRecordOwner(identity.channel, senderComparable, record, channelState);
    if (recordVerdict.decided) return { ok: recordVerdict.ok, reason: recordVerdict.reason };
  }
  const soleOwner = channelState.exists && channelState.botConfig
    ? resolveSoleLegacyOwner(identity.channel, channelState.botConfig)
    : null;
  if (soleOwner && soleOwner === senderComparable) return { ok: true, reason: '' };
  return { ok: false, reason: 'Sender is not a verified paired owner for this IM account.' };
}

/** @param {any} event */
function hasDisallowedActorMetadata(event) {
  if (event?.verifiedOwner !== true) return true;
  for (const rawRole of [event?.role, event?.senderRole, event?.actor?.kind]) {
    const role = cleanNonEmpty(rawRole).toLowerCase();
    if (role && role !== 'owner') return true;
  }
  const chatType = cleanNonEmpty(event?.chatType).toLowerCase();
  return !chatType || !PRIVATE_CHAT_TYPES.has(chatType);
}

/**
 * Verify that an IM Needs You callback comes from the verified paired Owner of
 * an explicit `(channel, accountId, canonicalSenderId)` — never forging owner
 * privilege blindly from `event.channel`.
 * @param {any} rt
 * @param {any} event
 * @returns {{ ok: true, identity: { channel: string, accountId: string, canonicalSenderId: string }, actor: { kind: 'owner', device: string } } | { ok: false, code: string, error: string }}
 */
function verifyNeedsYouOwnerActor(rt, event) {
  const channel = cleanNonEmpty(event?.channel).toLowerCase();
  const accountId = cleanNonEmpty(event?.accountId);
  const rawSender = cleanNonEmpty(event?.canonicalSenderId ?? event?.operatorId);
  const canonicalSenderId = SUPPORTED_IM_CHANNELS.has(channel)
    ? canonicalSenderIdForChannel(channel, rawSender)
    : rawSender;
  if (!SUPPORTED_IM_CHANNELS.has(channel) || !accountId || accountId === '*' || !canonicalSenderId || canonicalSenderId === '*') {
    return {
      ok: false,
      code: 'unauthorized_actor',
      error: 'Needs You callback requires a valid IM channel, accountId, and non-wildcard operatorId.',
    };
  }
  if (hasDisallowedActorMetadata(event)) {
    return {
      ok: false,
      code: 'unauthorized_actor',
      error: 'Needs You callback rejected: unverified, non-owner, or group-chat actor.',
    };
  }
  const identity = { channel, accountId, canonicalSenderId };
  const explicit = verifyExplicitOwnerHook(rt, identity, event);
  const verdict = explicit.decided
    ? explicit
    : verifyPersistedSingleOwner(cleanNonEmpty(rt?.dshHome), identity);
  if (!verdict.ok) {
    return {
      ok: false,
      code: 'unauthorized_actor',
      error: verdict.reason || 'Only the verified paired owner may adjudicate Needs You items.',
    };
  }
  return {
    ok: true,
    identity,
    actor: {
      kind: 'owner',
      device: `verified-im:${channel}:${accountId}`,
    },
  };
}

/** @param {any} rt @param {any} entry @returns {{ ok: true, botId: string } | { ok: false, code: string, error: string }} */
function validateActiveRouteEntry(rt, entry) {
  if (!entry || typeof entry !== 'object' || entry.enabled === false || entry.paused === true) {
    return { ok: false, code: 'bot_mismatch', error: '该 IM 账号绑定的队友路由已禁用或暂停。' };
  }
  const boundBotId = cleanNonEmpty(entry.botId);
  const bot = boundBotId ? rt.botsStore?.getBot?.(boundBotId) : null;
  if (!bot || bot.paused === true) {
    return { ok: false, code: 'bot_mismatch', error: '该 IM 账号绑定的队友不存在或已暂停。' };
  }
  return { ok: true, botId: bot.id };
}

/** @param {any} bot @param {string} channel @param {string} accountId */
function matchesExplicitImConnector(bot, channel, accountId) {
  const entry = bot?.connectors?.im?.[channel];
  if (!entry) return false;
  if (entry === true) return true;
  if (typeof entry === 'string') return cleanNonEmpty(entry) === accountId;
  if (typeof entry === 'object') {
    if (entry.enabled === false) return false;
    const boundAccount = cleanNonEmpty(entry.accountId ?? entry.botId ?? entry.id);
    return !boundAccount || boundAccount === accountId;
  }
  return false;
}

/** @param {any} rt @returns {{ ok: true, routes: Record<string, any> } | { ok: false, code: string, error: string }} */
function loadImRouteTable(rt) {
  const dshHome = cleanNonEmpty(rt?.dshHome);
  if (dshHome) {
    const routeDoc = readJsonFileSafe(path.join(dshHome, 'data', 'bots', '_meta', 'im-routes.json'));
    if (routeDoc.error) {
      return { ok: false, code: 'route_store_unreadable', error: 'IM 路由配置损坏，拒绝执行卡片审批操作。' };
    }
    if (routeDoc.exists) {
      const dataRoutes = routeDoc.data?.routes;
      return { ok: true, routes: dataRoutes && typeof dataRoutes === 'object' ? dataRoutes : {} };
    }
  }
  const listed = rt.connectorsService?.listChannelBotRoutes?.()?.routes;
  return { ok: true, routes: listed && typeof listed === 'object' ? listed : {} };
}

/**
 * Resolve the sole authoritative `boundBotId` for `(channel, accountId)`:
 * 1. Exact `${channel}:${accountId}` entry in `im-routes.json` (disabled never falls back)
 * 2. Channel-level `${channel}` entry in `im-routes.json` (disabled never falls back)
 * 3. Only when absent in `im-routes.json`: sole non-paused bot with explicit
 *    `connectors.im[channel]`, else sole non-paused bot with `imDefault === true`
 *    (0 or >=2 always fail closed).
 * @param {any} rt
 * @param {{ channel: string, accountId: string }} identity
 * @returns {{ ok: true, botId: string } | { ok: false, code: string, error: string }}
 */
function resolveBoundBotIdForImAccount(rt, { channel, accountId }) {
  const loaded = loadImRouteTable(rt);
  if (!loaded.ok) return loaded;
  const routes = loaded.routes;
  const exactKey = `${channel}:${accountId}`;
  if (Object.prototype.hasOwnProperty.call(routes, exactKey)) return validateActiveRouteEntry(rt, routes[exactKey]);
  if (Object.prototype.hasOwnProperty.call(routes, channel)) return validateActiveRouteEntry(rt, routes[channel]);

  const activeBots = (rt.botsStore?.listBots?.() ?? []).filter((/** @type {any} */ b) => b && !b.paused);
  const explicitMatches = activeBots.filter((/** @type {any} */ b) => matchesExplicitImConnector(b, channel, accountId));
  if (explicitMatches.length === 1) return { ok: true, botId: explicitMatches[0].id };
  if (explicitMatches.length > 1) {
    return { ok: false, code: 'bot_mismatch', error: '多个队友声明了该 IM 渠道且未配置显式路由，已拒绝操作。' };
  }
  const defaultMatches = activeBots.filter((/** @type {any} */ b) => b.imDefault === true);
  if (defaultMatches.length === 1) return { ok: true, botId: defaultMatches[0].id };
  return { ok: false, code: 'bot_mismatch', error: '该 IM 账号未绑定唯一有效队友路由，已拒绝操作。' };
}

/** @param {any} item @param {'approve' | 'snooze' | 'answer'} kind */
function validateNeedsYouItemStatus(item, kind) {
  if (item.status === 'done' || item.status === 'canceled') {
    return { ok: false, handled: true, code: 'item_closed', error: `该事项当前已处于 ${item.status} 状态，无需重复操作。` };
  }
  if (kind === 'approve' && item.status !== 'needs_you' && item.status !== 'planned') {
    return { ok: false, handled: true, code: 'invalid_state', error: `该事项当前处于 ${item.status} 状态，无法执行批准操作。` };
  }
  if (kind === 'snooze' && item.status !== 'needs_you') {
    return { ok: false, handled: true, code: 'invalid_state', error: `该事项当前处于 ${item.status} 状态，无法执行延后提醒操作。` };
  }
  return null;
}

/** @param {any} item @param {any} event */
function validateNeedsYouItemVersion(item, event) {
  const rawVersion = event?.expectedVersion !== undefined
    ? event.expectedVersion
    : (event?.expectedRevision !== undefined ? event.expectedRevision : event?.version);
  if (rawVersion === undefined || rawVersion === null) return null;
  if (typeof rawVersion !== 'number' || !Number.isSafeInteger(rawVersion) || rawVersion < 0) {
    return { ok: false, handled: true, code: 'invalid_version', error: '卡片版本号无效，请重新操作。' };
  }
  if (Number.isInteger(item.version) && rawVersion !== item.version) {
    return { ok: false, handled: true, code: 'stale_version', error: `该事项已更新至版本 ${item.version}，旧卡片操作已过期。` };
  }
  return null;
}

/** @param {any} item @param {any} event @param {'approve' | 'snooze' | 'answer'} kind @param {string} boundBotId */
function validateNeedsYouTargetItem(item, event, kind, boundBotId) {
  if (!item) {
    return { ok: false, handled: true, code: 'not_found', error: '未找到对应的工作项，可能已被移除。' };
  }
  if (!boundBotId || !item.ownerBotId || boundBotId !== item.ownerBotId) {
    return { ok: false, handled: true, code: 'bot_mismatch', error: '该 IM 账号绑定的队友与工作项归属不一致。' };
  }
  const eventBotId = cleanNonEmpty(event?.botId);
  if (eventBotId && eventBotId !== boundBotId) {
    return { ok: false, handled: true, code: 'bot_mismatch', error: '该卡片所属队友与工作项归属不一致。' };
  }
  return validateNeedsYouItemStatus(item, kind) ?? validateNeedsYouItemVersion(item, event);
}

/**
 * Execute a verified `needs_you_*` item action with idempotent message-ID dedup.
 * @param {any} rt
 * @param {'needs_you_approve' | 'needs_you_snooze' | 'needs_you_answer'} action
 * @param {string} itemUid
 * @param {any} event
 * @param {{ identity: { channel: string, accountId: string, canonicalSenderId: string }, actor: { kind: 'owner', device: string } }} auth
 * @param {Map<string, any>} dedupCache
 * @param {string} dedupKey
 */
function executeNeedsYouItemAction(rt, action, itemUid, event, auth, dedupCache, dedupKey) {
  const bound = resolveBoundBotIdForImAccount(rt, auth.identity);
  if (!bound.ok) {
    return { ok: false, handled: true, code: bound.code, error: bound.error };
  }
  const item = rt.itemsStore?.get?.(itemUid);
  const kind = action === 'needs_you_snooze' ? 'snooze' : (action === 'needs_you_answer' ? 'answer' : 'approve');
  const itemError = validateNeedsYouTargetItem(item, event, kind, bound.botId);
  if (itemError) return itemError;
  let outcome;
  if (kind === 'snooze') outcome = snoozeNeedsYouItem(rt, item, auth.actor);
  else if (kind === 'answer') outcome = answerNeedsYouItem(rt, item, auth.actor, event);
  else outcome = approveNeedsYouItem(rt, item, auth.actor, event);
  if (dedupKey && outcome?.ok) {
    recordDedupResult(dedupCache, dedupKey, outcome);
  }
  return outcome;
}

/**
 * Execute an IM `needs_you_approve` / `needs_you_snooze` / `needs_you_answer` /
 * `plan_gate_approve` / `plan_gate_reject` callback against `BotsRuntime`
 * with verified single-owner authentication and idempotent message-ID deduplication.
 * Synchronous for item actions and `plan_gate_reject`; returns a Promise for `plan_gate_approve`.
 * @param {any} rt
 * @param {any} event
 */
export function handleImNeedsYouAction(rt, event) {
  if (!rt || rt.isClosed?.()) return { handled: false };
  const action = parseActionKind(event);
  if (!action) {
    return { ok: false, handled: false, code: 'invalid_argument', error: 'itemUid and valid action are required.' };
  }
  const isPlanGate = action === 'plan_gate_approve' || action === 'plan_gate_reject';
  const itemUid = cleanNonEmpty(event?.itemUid);
  if (!isPlanGate && !itemUid) {
    return { ok: false, handled: false, code: 'invalid_argument', error: 'itemUid and valid action are required.' };
  }
  if (isPlanGate && (!cleanNonEmpty(event?.groupId) || !cleanNonEmpty(event?.planMessageId ?? event?.groupMessageId))) {
    return { ok: false, handled: false, code: 'invalid_argument', error: 'groupId and planMessageId are required.' };
  }
  const auth = verifyNeedsYouOwnerActor(rt, event);
  if (!auth.ok) {
    return { ok: false, handled: true, code: auth.code, error: auth.error };
  }
  const dedupCache = getDedupCache(rt);
  const dedupKey = buildDedupKey(action, event);
  if (dedupKey && dedupCache.has(dedupKey)) {
    return { ...dedupCache.get(dedupKey), deduplicated: true };
  }
  if (isPlanGate) {
    return executePlanGateAction({
      rt,
      action,
      event,
      actor: auth.actor,
      dedupCache,
      dedupKey,
      recordDedupResult,
      resolveRawBridge: resolveRawImOutboundBridge,
    });
  }
  return executeNeedsYouItemAction(rt, action, itemUid, event, auth, dedupCache, dedupKey);
}

/** @returns {Set<(bridge: any) => void>} */
function ensureBridgeListeners() {
  const store = /** @type {Record<symbol, any>} */ (globalThis);
  let listeners = store[IM_OUTBOUND_BRIDGE_LISTENERS_SYMBOL];
  if (!(listeners instanceof Set)) {
    listeners = new Set();
    store[IM_OUTBOUND_BRIDGE_LISTENERS_SYMBOL] = listeners;
  }
  return listeners;
}

/**
 * Register a Needs You callback handler on the active `dsh-im` outbound bridge
 * (and track late bridge activation in host mode) with symmetric cleanup.
 * @param {{ ctx?: any, explicitBridge?: any, getRuntime: () => any }} params
 */
export function bindImNeedsYouActionHandler({ ctx = null, explicitBridge = null, getRuntime }) {
  /** @type {any} */
  let boundBridge = null;
  /** @type {(() => void) | null} */
  let disposeCurrent = null;
  let disposed = false;
  const handler = async (/** @type {any} */ event) => handleImNeedsYouAction(getRuntime(), event);

  /** @param {any} bridge */
  const attachTo = (bridge) => {
    if (disposed || bridge === boundBridge) return;
    try { disposeCurrent?.(); } catch { /* Best-effort cleanup. */ }
    disposeCurrent = null;
    boundBridge = bridge ?? null;
    if (typeof boundBridge?.registerActionHandler === 'function') {
      disposeCurrent = boundBridge.registerActionHandler(handler);
    }
  };

  attachTo(resolveRawImOutboundBridge({ explicitBridge, ctx }));

  /** @type {((bridge: any) => void) | null} */
  let listener = null;
  if (!explicitBridge) {
    listener = (nextBridge) => {
      attachTo(nextBridge ?? resolveRawImOutboundBridge({ explicitBridge: null, ctx }));
    };
    ensureBridgeListeners().add(listener);
  }

  return () => {
    disposed = true;
    if (listener) {
      ensureBridgeListeners().delete(listener);
      listener = null;
    }
    try { disposeCurrent?.(); } catch { /* Best-effort cleanup. */ }
    disposeCurrent = null;
    boundBridge = null;
  };
}
