/**
 * Lossless Peer ID namespace utilities per Wisle Cloud Sharing Server Contract §2.
 *
 * All peer IDs use `peer~<machineId>~<localRawId>` where `<machineId>` strictly
 * matches `^mch_[0-9a-f]{32}$`. Parsing ALWAYS slices on ONLY the first two `~`
 * delimiters (NEVER `.split('~')`) so arbitrary `~`, `:`, or `/` characters
 * inside `<localRawId>` survive round-trips verbatim.
 */

export const PEER_PREFIX = 'peer~';
export const WS_SCOPE_PREFIX = 'ws~';
export const MACHINE_ID_RE = /^mch_[0-9a-f]{32}$/;
export const PEER_OFFLINE_CODE = 'peer/offline' as const;
export const LIVE_PEER_DELETE_SOURCE_ONLY_CODE = 'LIVE_PEER_DELETE_SOURCE_ONLY' as const;

export interface ParsedPeerId {
  machineId: string;
  localRawId: string;
}

export interface ParsedPeerWorkspaceFileScopeId {
  machineId: string;
  localWorkspaceId: string;
}

export interface PeerProvenance {
  shareSource: 'live-peer';
  originMachineId: string;
  originDeviceId: string;
  originHostName: string;
  originPlatform: string;
}

export interface PeerOfflineErrorPayload {
  code: typeof PEER_OFFLINE_CODE;
  message: string;
  details: {
    originMachineId: string;
    originHostName?: string;
  };
}

export const PEER_SESSION_SCALAR_KEYS = [
  'sessionId',
  'workspaceId',
  'parentSessionId',
  'childSessionId',
  'workspaceFileScopeId',
  'agentId',
  'eventId',
  'approvalId',
] as const;

export const PEER_SESSION_ARRAY_KEYS = [
  'pinnedSessionIds',
  'archivedSessionIds',
  'sessionIds',
] as const;

export const PEER_BOT_SCALAR_KEYS = [
  'botId',
  'groupId',
  'itemUid',
  'uid',
  'itemId',
  'reviewUid',
  'automationId',
  'waitId',
  'workId',
  'dispatchId',
  'id',
  'chatId',
  'sessionId',
  'chatSessionId',
  'homeSessionId',
  'activeRawSessionId',
  'chatPaneKey',
] as const;

export const PEER_BOT_ARRAY_KEYS = ['botIds', 'uids', 'ids'] as const;

export const DSH_BOTS_READ_METHODS: ReadonlySet<string> = new Set([
  'bots.list',
  'bots.get',
  'bots.roster',
  'bots.agentChoices',
  'bots.workerAgents',
  'bots.chats',
  'bots.chats.own',
  'bots.chats.search',
  'bots.chatTree',
  'bots.activity',
  'bots.avatar.read',
  'bots.soul.read',
  'bots.files.list',
  'bots.files.read',
  'bots.memory.list',
  'bots.memory.read',
  'bots.memory.search',
  'bots.memory.teamRead',
  'bots.memory.team.read',
  'bots.items.list',
  'bots.items.detail',
  'bots.items.show',
  'bots.items.owner.list',
  'bots.items.owner.show',
  'bots.work.list',
  'bots.work.diff',
  'bots.upNext.list',
  'bots.request.outcome',
  'bots.models',
  'bots.projects.list',
  'bots.projects.history',
  'bots.taskDeck.standing.list',
  'bots.taskDeck.standing.detail',
  'bots.taskDeck.task.detail',
  'bots.taskDeck.work.diff',
  'bots.crew.list',
  'bots.crew.candidates',
  'bots.automations.list',
  'bots.automations.claims',
  'bots.groups.list',
  'bots.groups.read',
  'bots.groups.messages',
  'bots.groups.items',
  'bots.budget.get',
  'bots.budget.usage',
  'bots.decisions.read',
  'bots.prompt.inspect',
  'bots.prompt.diff',
  'bots.tools.list',
  'bots.tools.details',
  'bots.tools.problems',
  'bots.connectors',
  'bots.connectors.list',
  'bots.connectors.routes',
  'bots.connectors.webhooks.list',
  'bots.voice.state',
  'bots.writableDirs.validate',
  'bots.access.list',
  'bots.permissions.resolved',
]);

export const DSH_BOTS_MUTATE_METHODS: ReadonlySet<string> = new Set([
  'bots.chat.open',
  'bots.chat.reset',
  'bots.chat.delete',
  'bots.chats.seen',
  'bots.chats.unseen',
  'bots.chats.sweepQuiet',
  'bots.upNext.seen',
  'bots.upNext.unseen',
  'bots.session.start',
  'bots.kickoff.retry',
  'bots.kickoff.dismiss',
  'bots.sendRunAgain',
  'bots.takeOver',
  'bots.avatar.upload',
  'bots.files.write',
  'bots.soul.write',
  'bots.memory.add',
  'bots.memory.edit',
  'bots.memory.teamWrite',
  'bots.memory.team.write',
  'bots.items.owner.opened',
  'bots.items.ownerComment',
  'bots.items.ownerStatus',
  'bots.items.ownerSnooze',
  'bots.items.ownerReassign',
  'bots.items.owner.comment',
  'bots.items.owner.status',
  'bots.items.owner.snooze',
  'bots.items.owner.reassign',
  'bots.items.owner.review',
  'bots.groups.send',
  'bots.groups.stop',
  'bots.groups.approvePlan',
  'bots.groups.newThread',
  'bots.groups.create',
  'bots.groups.rename',
  'bots.projects.continue',
  'bots.taskDeck.standing.toggle',
  'bots.taskDeck.standing.runNow',
  'bots.taskDeck.standing.create',
  'bots.taskDeck.standing.delete',
  'bots.taskDeck.work.merge',
  'bots.taskDeck.work.discard',
  'bots.automations.create',
  'bots.automations.update',
  'bots.automations.delete',
  'bots.automations.runNow',
  'bots.automations.cancelWait',
  'bots.lookAround.set',
  'bots.lookAround.lookNow',
  'bots.budget.set',
  'bots.decisions.append',
  'bots.crew.adopt',
  'bots.crew.release',
  'bots.tools.add',
  'bots.tools.update',
  'bots.tools.remove',
  'bots.skill.recordDraft',
  'bots.skill.recordSave',
  'bots.connectors.setRoute',
  'bots.connectors.setTaskEnabled',
  'bots.connectors.webhooks.create',
  'bots.connectors.webhooks.delete',
  'bots.access.decide',
  'bots.update',
  'bots.work.stop',
  'bots.work.merge',
  'bots.work.discard',
]);

export const DSH_BOTS_BLOCKED_METHODS: ReadonlySet<string> = new Set([
  'bots.delete',
  'bots.settings.set',
  'bots.settings.update',
  'bots.connectors.update',
]);

export type PeerBotMethodClassification = 'read' | 'mutate' | 'blocked' | 'unknown';

export function classifyPeerBotMethod(method: string): PeerBotMethodClassification {
  if (DSH_BOTS_BLOCKED_METHODS.has(method)) return 'blocked';
  if (DSH_BOTS_READ_METHODS.has(method)) return 'read';
  if (DSH_BOTS_MUTATE_METHODS.has(method)) return 'mutate';
  return 'unknown';
}

export function isValidMachineId(raw: unknown): raw is string {
  return typeof raw === 'string' && MACHINE_ID_RE.test(raw);
}

/**
 * Lossless first-two-tilde parser per Contract §2.2.
 * Never uses `.split('~')`.
 */
export function parsePeerId(raw: unknown): ParsedPeerId | null {
  if (typeof raw !== 'string' || !raw.startsWith(PEER_PREFIX)) return null;
  const secondTilde = raw.indexOf('~', PEER_PREFIX.length);
  if (secondTilde <= PEER_PREFIX.length) return null;
  const machineId = raw.slice(PEER_PREFIX.length, secondTilde);
  if (!MACHINE_ID_RE.test(machineId)) return null;
  const localRawId = raw.slice(secondTilde + 1);
  if (!localRawId || localRawId.trim().length === 0 || /[\0\r\n]/.test(localRawId)) return null;
  return { machineId, localRawId };
}

export function formatPeerId(machineId: string, localRawId: string): string {
  if (!isValidMachineId(machineId)) {
    throw new Error(`Invalid machineId: ${machineId}`);
  }
  if (!localRawId || localRawId.trim().length === 0 || /[\0\r\n]/.test(localRawId)) {
    throw new Error('localRawId must be a non-empty string without control characters');
  }
  return `${PEER_PREFIX}${machineId}~${localRawId}`;
}

export function isPeerId(raw: unknown): raw is string {
  return parsePeerId(raw) !== null;
}

/**
 * Field-scoped `ws~` disambiguation parser per Contract §2.4.
 * Use ONLY on `workspaceFileScopeId` and `workspaceFiles.*` directory-scope parameters;
 * NEVER strip leading `ws~` on ordinary `sessionId` fields.
 */
export function parsePeerWorkspaceFileScopeId(
  scopeId: unknown,
): ParsedPeerWorkspaceFileScopeId | null {
  const parsed = parsePeerId(scopeId);
  if (!parsed || !parsed.localRawId.startsWith(WS_SCOPE_PREFIX)) return null;
  const localWorkspaceId = parsed.localRawId.slice(WS_SCOPE_PREFIX.length);
  if (
    !localWorkspaceId ||
    localWorkspaceId.trim().length === 0 ||
    /[\0\r\n]/.test(localWorkspaceId)
  ) {
    return null;
  }
  return { machineId: parsed.machineId, localWorkspaceId };
}

export function formatPeerWorkspaceFileScopeId(
  machineId: string,
  localWorkspaceId: string,
): string {
  if (!localWorkspaceId || localWorkspaceId.trim().length === 0 || /[\0\r\n]/.test(localWorkspaceId)) {
    throw new Error('localWorkspaceId must be a non-empty string without control characters');
  }
  return formatPeerId(machineId, `${WS_SCOPE_PREFIX}${localWorkspaceId}`);
}

export function makePeerOfflineErrorPayload(
  originMachineId: string,
  originHostName?: string | null,
): PeerOfflineErrorPayload {
  return {
    code: PEER_OFFLINE_CODE,
    message: 'Target shared device is offline',
    details: {
      originMachineId,
      ...(originHostName ? { originHostName } : {}),
    },
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const ALL_SCALAR_KEYS: ReadonlySet<string> = new Set([
  ...PEER_SESSION_SCALAR_KEYS,
  ...PEER_BOT_SCALAR_KEYS,
]);
const SESSION_SCALAR_KEY_SET: ReadonlySet<string> = new Set(PEER_SESSION_SCALAR_KEYS);
const BOT_SCALAR_KEY_SET: ReadonlySet<string> = new Set(PEER_BOT_SCALAR_KEYS);

const ALL_ARRAY_KEYS: ReadonlySet<string> = new Set([
  ...PEER_SESSION_ARRAY_KEYS,
  ...PEER_BOT_ARRAY_KEYS,
]);
const SESSION_ARRAY_KEY_SET: ReadonlySet<string> = new Set(PEER_SESSION_ARRAY_KEYS);
const BOT_ARRAY_KEY_SET: ReadonlySet<string> = new Set(PEER_BOT_ARRAY_KEYS);

function resolveKeySets(mode: 'session' | 'bot' | 'all' = 'all'): {
  scalarKeys: ReadonlySet<string>;
  arrayKeys: ReadonlySet<string>;
} {
  if (mode === 'session') {
    return { scalarKeys: SESSION_SCALAR_KEY_SET, arrayKeys: SESSION_ARRAY_KEY_SET };
  }
  if (mode === 'bot') {
    return { scalarKeys: BOT_SCALAR_KEY_SET, arrayKeys: BOT_ARRAY_KEY_SET };
  }
  return { scalarKeys: ALL_SCALAR_KEYS, arrayKeys: ALL_ARRAY_KEYS };
}

/**
 * Inspect nested request/RPC parameters for the first `peer~<machineId>~<localRawId>` target.
 */
export function findPeerIdInParams(
  params: unknown,
  options?: { mode?: 'session' | 'bot' | 'all'; extraKeys?: readonly string[] },
): { key: string; entityId: string; parsed: ParsedPeerId } | null {
  if (!isPlainRecord(params)) return null;
  const { scalarKeys, arrayKeys } = resolveKeySets(options?.mode ?? 'all');
  const extraKeySet = options?.extraKeys ? new Set(options.extraKeys) : null;

  const inspectObject = (
    obj: Record<string, unknown>,
    depth: number,
  ): { key: string; entityId: string; parsed: ParsedPeerId } | null => {
    if (depth > 6) return null;

    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === 'string' && (scalarKeys.has(k) || extraKeySet?.has(k))) {
        const parsed = parsePeerId(v);
        if (parsed) return { key: k, entityId: v, parsed };
      }
    }

    for (const [k, v] of Object.entries(obj)) {
      if (Array.isArray(v) && arrayKeys.has(k)) {
        for (const item of v) {
          if (typeof item === 'string') {
            const parsed = parsePeerId(item);
            if (parsed) return { key: k, entityId: item, parsed };
          }
        }
      }
    }

    const items = obj.items;
    if (Array.isArray(items)) {
      for (const entry of items) {
        if (isPlainRecord(entry)) {
          for (const field of ['uid', 'id', 'sessionId', 'workspaceId', 'botId'] as const) {
            const val = entry[field];
            if (typeof val === 'string') {
              const parsed = parsePeerId(val);
              if (parsed) return { key: `items[].${field}`, entityId: val, parsed };
            }
          }
        }
      }
    }

    for (const containerKey of ['address', 'request', 'args', 'params', 'payload'] as const) {
      const nested = obj[containerKey];
      if (isPlainRecord(nested)) {
        const found = inspectObject(nested, depth + 1);
        if (found) return found;
      }
    }

    return null;
  };

  return inspectObject(params, 0);
}

/**
 * Strip `peer~<machineId>~` prefixes from entity IDs in an inbound request before
 * forwarding to the source PC tunnel. Returns a new cloned structure without mutating input.
 */
export function stripPeerEntityIds<T>(
  value: T,
  expectedMachineId?: string,
  options?: { mode?: 'session' | 'bot' | 'all' },
): T {
  const { scalarKeys, arrayKeys } = resolveKeySets(options?.mode ?? 'all');

  const stripOne = (raw: string): string => {
    const parsed = parsePeerId(raw);
    if (!parsed) return raw;
    if (expectedMachineId && parsed.machineId !== expectedMachineId) return raw;
    return parsed.localRawId;
  };

  const walk = (node: unknown, depth: number): unknown => {
    if (depth > 8 || node === null || typeof node !== 'object') return node;
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }
    const obj = node as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === 'string' && scalarKeys.has(k)) {
        out[k] = stripOne(v);
      } else if (Array.isArray(v) && arrayKeys.has(k)) {
        out[k] = v.map((entry) => (typeof entry === 'string' ? stripOne(entry) : walk(entry, depth + 1)));
      } else if (v !== null && typeof v === 'object') {
        out[k] = walk(v, depth + 1);
      } else {
        out[k] = v;
      }
    }
    return out;
  };

  return walk(value, 0) as T;
}

/**
 * Prefix unprefixed local entity IDs with `peer~<machineId>~` on outbound responses/events
 * coming from a source PC tunnel. Already-prefixed IDs for the same machine are left untouched.
 */
export function prefixPeerEntityIds<T>(
  value: T,
  machineId: string,
  options?: { mode?: 'session' | 'bot' | 'all' },
): T {
  if (!isValidMachineId(machineId)) {
    throw new Error(`Invalid machineId: ${machineId}`);
  }
  const { scalarKeys, arrayKeys } = resolveKeySets(options?.mode ?? 'all');

  const prefixOne = (raw: string): string => {
    if (!raw || raw.trim().length === 0 || /[\0\r\n]/.test(raw)) return raw;
    const parsed = parsePeerId(raw);
    if (parsed && parsed.machineId === machineId) return raw;
    return formatPeerId(machineId, raw);
  };

  const walk = (node: unknown, depth: number): unknown => {
    if (depth > 8 || node === null || typeof node !== 'object') return node;
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }
    const obj = node as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === 'string' && scalarKeys.has(k)) {
        out[k] = prefixOne(v);
      } else if (Array.isArray(v) && arrayKeys.has(k)) {
        out[k] = v.map((entry) =>
          typeof entry === 'string' ? prefixOne(entry) : walk(entry, depth + 1),
        );
      } else if (v !== null && typeof v === 'object') {
        out[k] = walk(v, depth + 1);
      } else {
        out[k] = v;
      }
    }
    return out;
  };

  return walk(value, 0) as T;
}
