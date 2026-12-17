/** A crew link keeps an ordinary DSH session. Sharing team conventions requires a separate owner grant. */
import { controllerFrom, rowSummary, sessionRowsFrom } from '../shared.js';
import { withTransaction } from './db.js';
import { isWhaleV1Path } from './fs-home.js';

/** @param {string} sid */
const grantKey = sid => `crewRules:${sid}`;

/** @param {any} botsStore @param {any} adoption */
export function canShareCrewRules(botsStore, adoption) {
  if (adoption?.status !== 'active') return false;
  const grant = botsStore.getSetting(grantKey(adoption.sessionId));
  return grant?.botId === adoption.botId && grant.membershipEpoch === adoption.membershipEpoch;
}

/** @param {any} deps @param {string} sid */
function isReservedSession({ botsStore, workStore }, sid) {
  return !sid || botsStore.getBotByChatSessionId(sid) || botsStore.getChat(sid) || workStore.getWorkByDispatch(sid);
}

/** @param {any} row @param {ReturnType<typeof rowSummary>} summary */
function isSpecialSession(row, summary) {
  return row.origin === 'subagent' || row.presentation?.owner || summary.owner || row.blank || row.formatStatus === 'migration-required';
}

function notOrdinary() {
  return Object.assign(new Error('请选择已有的普通会话，不能选择队友主页或其他专用会话。'), { code: 'not_ordinary_session' });
}

/** @param {any} deps @param {(id: string) => any} requireBot */
export function createCrewService(deps, requireBot) {
  const { botsStore, workStore, eventBus, db, ctx, dshHome } = deps;

  /** @param {() => any} write */
  const commit = write => db ? withTransaction(db, write) : write();

  /** @param {string} botId */
  async function listCrewCandidates(botId, wantedId = '') {
    requireBot(botId);
    const controller = deps.sessionRuntime?.controllerOf ? deps.sessionRuntime.controllerOf() : controllerFrom(ctx);
    if (!controller?.list) throw Object.assign(new Error('Session list unavailable'), { code: 'session-controller-unavailable' });
    const rows = sessionRowsFrom(await controller.list({}, new AbortController().signal));
    const sessions = [];
    const excludedDirs = new Map();
    for (const row of rows) {
      const summary = rowSummary(row);
      if (wantedId && summary.sessionId !== wantedId) continue;
      if (isSpecialSession(row, summary)) continue;
      if (!excludedDirs.has(summary.cwd)) excludedDirs.set(summary.cwd, isWhaleV1Path(dshHome, summary.cwd));
      if (excludedDirs.get(summary.cwd)) continue;
      if (isReservedSession(deps, summary.sessionId)) continue;
      const current = workStore.getCrewAdoption(summary.sessionId);
      if (current?.status === 'active' && current.botId !== botId) continue;
      sessions.push({ ...summary, shareRules: canShareCrewRules(botsStore, current) });
    }
    return { sessions };
  }

  /** @param {string} botId @param {any} input */
  function adoptSession(botId, input) {
    requireBot(botId);
    const sessionId = String(input?.sessionId ?? '').trim();
    if (isReservedSession(deps, sessionId)) throw notOrdinary();
    // Keep offline, link-only calls synchronous. Only an explicit owner choice can change sharing.
    if (typeof input.shareRules !== 'boolean') return saveLink(botId, sessionId, input);
    return listCrewCandidates(botId, sessionId).then(({ sessions }) => {
      if (!sessions[0]) throw notOrdinary();
      return saveLink(botId, sessionId, input, sessions[0]);
    });
  }

  /** @param {string} botId @param {string} sessionId @param {any} input @param {any} [row] */
  function saveLink(botId, sessionId, input, row) {
    const adoption = commit(() => {
      requireBot(botId);
      if (isReservedSession(deps, sessionId)) throw notOrdinary();
      const current = workStore.getCrewAdoption(sessionId);
      const old = current?.status === 'active' && current.botId === botId ? current : null;
      const saved = workStore.adoptCrewSession({
        botId, sessionId, workspaceId: input.workspaceId ?? old?.workspaceId, role: input.role || old?.role,
        title: input.title || old?.title || row?.title, cwd: row?.cwd || input.cwd || old?.cwd,
      });
      if (input.shareRules === true) {
        botsStore.setSetting(grantKey(sessionId), { botId, membershipEpoch: saved.membershipEpoch });
      } else if (input.shareRules === false) {
        botsStore.deleteSetting(grantKey(sessionId));
      }
      return { ...saved, shareRules: canShareCrewRules(botsStore, saved) };
    });
    eventBus.emit({ botIds: [botId], kinds: ['chats', 'workers', 'bot'] });
    return { ok: true, adoption };
  }

  /** @param {string} sessionId @param {{botId?: string, membershipEpoch?: number}} [options] */
  function releaseCrewSession(sessionId, { botId, membershipEpoch } = {}) {
    const released = commit(() => {
      const saved = workStore.releaseCrewSession(sessionId, { botId, membershipEpoch });
      if (saved) botsStore.deleteSetting(grantKey(sessionId));
      return saved;
    });
    if (released) eventBus.emit({ botIds: [released.botId], kinds: ['chats', 'workers', 'bot'] });
    return { ok: Boolean(released), adoption: released };
  }

  /** @param {{ botId?: string | null, status?: string }} [options] */
  function listCrewAdoptions({ botId = null, status = 'active' } = {}) {
    if (botId) requireBot(botId);
    const rows = workStore.listCrewAdoptions({ botId, status });
    return { botId, adoptions: rows.map((/** @type {any} */ row) => ({ ...row, shareRules: canShareCrewRules(botsStore, row) })) };
  }

  return { listCrewCandidates, adoptSession, releaseCrewSession, listCrewAdoptions };
}
