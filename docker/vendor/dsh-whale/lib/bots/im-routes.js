/**
 * Pure IM route normalization, hydration, and connector view helpers shared by
 * `connectors-service.js`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { BOT_IM_CHANNELS } from '../../src/shared/index.js';

/** @type {Readonly<Record<string, string>>} */
const CHANNEL_LABELS = Object.freeze({
  feishu: 'Feishu', wecom: 'WeCom', dingtalk: 'DingTalk',
  telegram: 'Telegram', discord: 'Discord', slack: 'Slack',
  qq: 'QQ', weixin: 'Weixin', whatsapp: 'WhatsApp',
});

/** @type {Readonly<Record<string, 'interactive_card' | 'command_fallback'>>} */
export const IM_CHANNEL_CARD_CAPABILITIES = Object.freeze({
  feishu: 'interactive_card',
  slack: 'interactive_card',
  telegram: 'interactive_card',
  discord: 'interactive_card',
  dingtalk: 'command_fallback',
  wecom: 'command_fallback',
  qq: 'command_fallback',
  weixin: 'command_fallback',
  whatsapp: 'command_fallback',
});

export const IM_ROUTES_SCHEMA_VERSION = 2;

const CHANNEL_SET = new Set(BOT_IM_CHANNELS);

/** @param {unknown} value */
const cleanStr = (value) => (typeof value === 'string' && value.trim() ? value.trim() : '');

/** @param {string} channel @param {string | null | undefined} accountId */
export function buildRouteKey(channel, accountId) {
  const normChannel = cleanStr(channel).toLowerCase();
  if (!CHANNEL_SET.has(normChannel)) {
    throw Object.assign(new Error(`Unsupported IM channel: ${String(channel ?? '')}`), { code: 'invalid_argument' });
  }
  const normAccount = cleanStr(accountId);
  return {
    channel: normChannel,
    accountId: normAccount || null,
    routeKey: normAccount ? `${normChannel}:${normAccount}` : normChannel,
  };
}

/**
 * Resolve effective `/task` enabled flag across explicit override, route entry, and channel settings.
 * @param {{ explicit?: unknown, entryTasksEnabled?: unknown, settingTasksEnabled?: unknown }} params
 */
export function resolveTasksEnabled({ explicit, entryTasksEnabled, settingTasksEnabled }) {
  if (typeof explicit === 'boolean') return explicit;
  if (entryTasksEnabled !== undefined) return entryTasksEnabled !== false;
  if (settingTasksEnabled !== undefined) return settingTasksEnabled !== false;
  return true;
}

/** @param {string} routeKey @param {any} entry */
function parseRouteIdentity(routeKey, entry) {
  const colonIdx = routeKey.indexOf(':');
  const channel = entry.channel ?? (colonIdx >= 0 ? routeKey.slice(0, colonIdx) : routeKey);
  const accountId = entry.accountId ?? (colonIdx >= 0 ? routeKey.slice(colonIdx + 1) : null);
  const isGroup = entry.targetKind === 'group' || (!cleanStr(entry.botId) && Boolean(cleanStr(entry.groupId)));
  return { channel, accountId, targetKind: isGroup ? 'group' : 'bot' };
}

/** @param {Record<string, any>} base @param {any} entry @param {any} groupsStore */
function hydrateGroupRouteEntry(base, entry, groupsStore) {
  const groupId = cleanStr(entry.groupId) || null;
  const liveGroup = groupId && typeof groupsStore?.getGroup === 'function' ? groupsStore.getGroup(groupId) : null;
  return {
    ...base,
    botId: null,
    botName: null,
    groupId,
    groupName: liveGroup?.name ?? entry.groupName ?? null,
    threadId: cleanStr(entry.threadId),
    sessionId: '',
    enabled: entry.enabled !== false,
  };
}

/** @param {Record<string, any>} base @param {any} entry @param {any} botsStore */
function hydrateBotRouteEntry(base, entry, botsStore) {
  const liveBot = entry.botId ? botsStore.getBot(entry.botId) : null;
  return {
    ...base,
    botId: entry.botId ?? null,
    botName: liveBot?.name ?? entry.botName ?? null,
    groupId: null,
    groupName: null,
    threadId: '',
    sessionId: liveBot?.chatSessionId ?? entry.sessionId ?? '',
    enabled: liveBot ? !liveBot.paused : (entry.enabled !== false),
  };
}

/** @param {string} routeKey @param {any} entry @param {any} botsStore @param {any} groupsStore @param {number} fallbackUpdatedAt @param {Record<string, any>} [channelSettings] */
export function hydrateRouteEntry(routeKey, entry, botsStore, groupsStore, fallbackUpdatedAt, channelSettings = {}) {
  const { channel, accountId, targetKind } = parseRouteIdentity(routeKey, entry);
  const settingsEntry = channelSettings?.[routeKey] ?? channelSettings?.[channel] ?? null;
  const tasksEnabled = resolveTasksEnabled({
    entryTasksEnabled: entry.tasksEnabled,
    settingTasksEnabled: settingsEntry?.tasksEnabled,
  });
  const base = {
    routeKey,
    channel,
    accountId,
    targetKind,
    tasksEnabled,
    updatedAt: entry.updatedAt ?? fallbackUpdatedAt,
  };
  return targetKind === 'group'
    ? hydrateGroupRouteEntry(base, entry, groupsStore)
    : hydrateBotRouteEntry(base, entry, botsStore);
}

/**
 * Build a persisted v2 route entry for either a Bot or a Group Room.
 * @param {{
 *   channel: string,
 *   accountId: string | null,
 *   targetKind: 'bot' | 'group',
 *   bot?: any,
 *   group?: any,
 *   threadId?: string,
 *   tasksEnabled: boolean,
 *   now: number,
 * }} input
 */
export function buildPersistedRouteEntry({ channel, accountId, targetKind, bot = null, group = null, threadId = '', tasksEnabled, now }) {
  if (targetKind === 'group') {
    return {
      channel,
      accountId,
      targetKind: 'group',
      botId: null,
      botName: null,
      groupId: group.id,
      groupName: group.name ?? group.id,
      threadId,
      sessionId: '',
      enabled: true,
      tasksEnabled,
      updatedAt: now,
    };
  }
  return {
    channel,
    accountId,
    targetKind: 'bot',
    botId: bot.id,
    botName: bot.name,
    groupId: null,
    groupName: null,
    threadId: '',
    sessionId: bot.chatSessionId ?? '',
    enabled: !bot.paused,
    tasksEnabled,
    updatedAt: now,
  };
}

/** @param {any} primaryRoute */
function projectPrimaryRoute(primaryRoute) {
  if (primaryRoute?.targetKind === 'group') {
    return {
      targetKind: 'group',
      routeTargetKind: 'group',
      routeBotId: null,
      routeGroupId: primaryRoute.groupId ?? null,
      routeGroupName: primaryRoute.groupName ?? null,
      routeThreadId: primaryRoute.threadId ?? '',
    };
  }
  return {
    targetKind: 'bot',
    routeTargetKind: 'bot',
    routeBotId: primaryRoute?.botId ?? null,
    routeGroupId: null,
    routeGroupName: null,
    routeThreadId: '',
  };
}

/**
 * Format one IM channel entry for `listConnectors(botId)`.
 * @param {{ ch: any, bot: any, bound: any, botRoutes: any[], allRouteDoc: any }} params
 */
export function formatConnectorChannelView({ ch, bot, bound, botRoutes, allRouteDoc }) {
  const channelRoutes = botRoutes.filter((r) => r.channel === ch.kind);
  const primaryRoute = allRouteDoc.routes[ch.kind]
    ?? allRouteDoc.items.find((/** @type {any} */ r) => r.channel === ch.kind)
    ?? null;
  const setting = allRouteDoc.channelSettings?.[ch.kind] ?? null;
  const tasksEnabled = resolveTasksEnabled({
    entryTasksEnabled: primaryRoute?.tasksEnabled,
    settingTasksEnabled: setting?.tasksEnabled,
  });
  const projection = projectPrimaryRoute(primaryRoute);
  const isDefaultBound = bot.imDefault === true && ch.configured && projection.targetKind !== 'group';
  return {
    ...ch,
    cardCapability: IM_CHANNEL_CARD_CAPABILITIES[ch.kind] ?? 'command_fallback',
    tasksEnabled,
    route: primaryRoute,
    ...projection,
    bound: Boolean(channelRoutes.length > 0 || bound.im?.[ch.kind] || isDefaultBound),
    routes: channelRoutes,
  };
}

/** @param {any} ch @param {Record<string, any>} allRoutes @param {Record<string, string>} routes */
export function formatImChannelRouteFields(ch, allRoutes, routes) {
  const fullRoute = allRoutes[ch.kind] ?? ch.route ?? {};
  const targetKind = fullRoute.targetKind ?? ch.routeTargetKind ?? 'bot';
  if (targetKind === 'group') {
    return {
      ...ch,
      routeTargetKind: 'group',
      routeBotId: null,
      routeGroupId: fullRoute.groupId ?? ch.routeGroupId ?? null,
      routeGroupName: fullRoute.groupName ?? ch.routeGroupName ?? null,
      routeThreadId: fullRoute.threadId ?? ch.routeThreadId ?? '',
    };
  }
  const firstBotId = Array.isArray(ch.routes) && ch.routes[0] ? ch.routes[0].botId : null;
  return {
    ...ch,
    routeTargetKind: 'bot',
    routeBotId: fullRoute.botId ?? routes[ch.kind] ?? firstBotId ?? null,
    routeGroupId: null,
    routeGroupName: null,
    routeThreadId: '',
  };
}

/** @param {any} obj @param {string[]} keys */
function firstCleanField(obj, keys) {
  for (const k of keys) {
    const val = cleanStr(obj?.[k]);
    if (val) return val;
  }
  return '';
}

/** @param {string} filePath */
function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

/** @param {any} item @param {string} [channel] */
function resolveAccountIdForChannel(item, channel) {
  const primary = firstCleanField(item, ['botId', 'id']);
  if (primary) return primary;
  if (channel === 'dingtalk') {
    const clientId = cleanStr(item?.clientId);
    if (clientId) return `dt_${crypto.createHash('sha256').update(clientId).digest('hex').slice(0, 24)}`;
  }
  return firstCleanField(item, ['accountId', 'appId', 'clientId', 'platformId']);
}

/** @param {any} item @param {string} [channel] */
function mapAccountEntry(item, channel) {
  if (!item || typeof item !== 'object' || item.deletionPending === true) return null;
  const accountId = resolveAccountIdForChannel(item, channel);
  if (!accountId) return null;
  const label = firstCleanField(item, ['botName', 'name', 'displayName']) || accountId;
  return { accountId, label, enabled: item.enabled !== false };
}

/** @param {any} entry @param {string} [channel] */
function extractAccountsFromChannelDoc(entry, channel) {
  if (!entry || typeof entry !== 'object') return [];
  const rawList = Array.isArray(entry.bots) ? entry.bots : (Array.isArray(entry.accounts) ? entry.accounts : []);
  const accounts = rawList.map((/** @type {any} */ item) => mapAccountEntry(item, channel)).filter(Boolean);
  if (accounts.length > 0) return accounts;
  const fallbackId = resolveAccountIdForChannel(entry, channel);
  if (!fallbackId) return [];
  return [{ accountId: fallbackId, label: firstCleanField(entry, ['botName', 'name']) || fallbackId, enabled: entry.enabled !== false }];
}

/** @param {string} dshHome @param {string} kind */
function probeDirectChannelFiles(dshHome, kind) {
  const candidates = [
    path.join(dshHome, 'integrations', 'dsh-im', kind, 'config.json'),
    path.join(dshHome, 'integrations', 'dsh-im', `${kind}.json`),
    path.join(dshHome, 'integrations', `dsh-${kind}`, 'config.json'),
  ];
  for (const file of candidates) {
    const doc = readJsonSafe(file);
    if (!doc) continue;
    const accounts = extractAccountsFromChannelDoc(doc, kind);
    const hasConfigured = accounts.length > 0 || doc.enabled === true;
    if (hasConfigured || doc.enabled !== undefined) {
      return { configured: hasConfigured && doc.enabled !== false, accounts, source: file };
    }
  }
  return null;
}

/** @param {any} section @param {string} source @param {boolean} requireKeys @param {string} kind */
function probeSectionEntry(section, source, requireKeys, kind) {
  if (!section || typeof section !== 'object') return null;
  const accounts = extractAccountsFromChannelDoc(section, kind);
  const nonEmpty = !requireKeys || accounts.length > 0 || Object.keys(section).length > 0;
  return { configured: section.enabled !== false && nonEmpty, accounts, source };
}

/** @param {string} dshHome @param {string} kind @param {any} unifiedIm @param {any} legacyIm */
function probeChannelConfig(dshHome, kind, unifiedIm, legacyIm) {
  const direct = probeDirectChannelFiles(dshHome, kind);
  if (direct) return direct;
  const fromUnified = probeSectionEntry(
    unifiedIm?.channels?.[kind] ?? unifiedIm?.[kind],
    path.join(dshHome, 'integrations', 'dsh-im', 'config.json'),
    true,
    kind,
  );
  if (fromUnified) return fromUnified;
  const fromLegacy = probeSectionEntry(
    legacyIm?.channels?.[kind] ?? legacyIm?.[kind],
    path.join(dshHome, 'data', 'im', 'config.json'),
    false,
    kind,
  );
  return fromLegacy ?? { configured: false, accounts: [], source: null };
}

/**
 * Inspect local `dsh-im` configuration files read-only across all 9 channels.
 * Reads `$DSH_HOME/integrations/dsh-im/` (and per-channel `integrations/dsh-<kind>/`),
 * falling back to legacy `$DSH_HOME/data/im/config.json`.
 * @param {string} dshHome
 */
export function inspectLocalImChannels(dshHome) {
  const unifiedIm = dshHome ? readJsonSafe(path.join(dshHome, 'integrations', 'dsh-im', 'config.json')) : null;
  const legacyIm = dshHome ? readJsonSafe(path.join(dshHome, 'data', 'im', 'config.json')) : null;
  return BOT_IM_CHANNELS.map((kind) => {
    const probed = dshHome ? probeChannelConfig(dshHome, kind, unifiedIm, legacyIm) : { configured: false, accounts: [], source: null };
    return {
      kind,
      configured: probed.configured,
      enabled: probed.configured,
      label: CHANNEL_LABELS[kind] ?? kind,
      accounts: probed.accounts,
      configSource: probed.source,
    };
  });
}
