/**
 * 0ms read-only workspace discovery (`bot_list_workspaces`) and shared
 * known-workspace aggregation for Wisle Bots (`dsh-bot`).
 *
 * Aggregation priority (canonical realpath deduped):
 *   1. Bot's bound workspace (retaining `needs_rebind` status when broken)
 *   2. Validated `handedPairedWorkspaces`
 *   3. Harness `workspaceRegistry` via `listRegisteredWorkspacesSync`
 *   4. Optional read-only legacy `$DSH_HOME/projects/*` (`includeLegacy: true`)
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  NON_OWNER_IM_REFUSAL_TEXT,
  TAINTED_SESSION_REFUSAL_TEXT,
  isNonOwnerImTurn,
  isSessionTainted,
} from '../call-origin.js';
import {
  listLegacyProjectOptionsSync,
  listRegisteredWorkspacesSync,
  normalizeComparePath,
  resolveBoundWorkspaceContext,
  validateLocalWorkspaceCwd,
} from './service-projects.js';
import { unwrapCordisHost } from './cordis-service.js';

export const BOT_LIST_WORKSPACES_PARAMETERS = Object.freeze({
  query: { type: 'string', description: 'Optional case-insensitive substring filter over title, path, id, or source.' },
  includeLegacy: { type: 'boolean', description: 'Include read-only legacy $DSH_HOME/projects entries (default false).' },
  limit: { type: 'number', description: 'Maximum workspaces to return (1..100, default 30).' },
});

/** @param {string} detail */
const okOut = (detail) => ({ ok: true, detail });
/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });

/**
 * In-tool fail-closed guard refusing non-owner IM and tainted sessions.
 * @param {any} exec
 */
export function checkSensitiveTurnRefusal(exec) {
  if (isNonOwnerImTurn(exec)) {
    return errOut(JSON.stringify({ ok: false, code: 'BOT_NON_OWNER_IM_BLOCKED', error: NON_OWNER_IM_REFUSAL_TEXT }));
  }
  if (isSessionTainted(exec?.agent ?? exec?.session ?? exec)) {
    return errOut(JSON.stringify({ ok: false, code: 'BOT_SESSION_TAINTED_BLOCKED', error: TAINTED_SESSION_REFUSAL_TEXT }));
  }
  return null;
}

/**
 * O(1) Git repository indicator check (handles both `.git/` dirs and worktree `.git` files).
 * @param {string | null | undefined} dirPath
 */
export function isGitRepoSync(dirPath) {
  if (!dirPath || typeof dirPath !== 'string') return false;
  try {
    return fs.existsSync(path.join(dirPath, '.git'));
  } catch {
    return false;
  }
}

/** @param {unknown} raw */
function toEpochMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

/** @param {any} existing @param {any} incoming */
function mergeWorkspaceMetadata(existing, incoming) {
  if (!existing.worktreeId && incoming.worktreeId) existing.worktreeId = incoming.worktreeId;
  if (!existing.updatedAt && incoming.updatedAt) existing.updatedAt = incoming.updatedAt;
  if (!existing.createdAt && incoming.createdAt) existing.createdAt = incoming.createdAt;
  if ((!existing.sessionCount || existing.sessionCount === 0) && incoming.sessionCount) {
    existing.sessionCount = incoming.sessionCount;
  }
  if (existing.id === existing.path && incoming.id && incoming.id !== incoming.path) {
    existing.registryId = incoming.id;
  }
}

/**
 * Create a canonical realpath + id deduplicated collector for known workspaces.
 */
function createWorkspaceCollector() {
  /** @type {any[]} */
  const items = [];
  /** @type {Map<string, any>} */
  const byPath = new Map();
  /** @type {Map<string, any>} */
  const byId = new Map();

  /** @param {any} entry */
  const add = (entry) => {
    if (!entry) return;
    const pathKey = entry.path ? normalizeComparePath(entry.path) : null;
    if (pathKey && byPath.has(pathKey)) {
      mergeWorkspaceMetadata(byPath.get(pathKey), entry);
      return;
    }
    if (entry.id && byId.has(entry.id)) {
      mergeWorkspaceMetadata(byId.get(entry.id), entry);
      return;
    }
    items.push(entry);
    if (pathKey) byPath.set(pathKey, entry);
    if (entry.id) byId.set(entry.id, entry);
  };

  return { items, add };
}

/** @param {any} runtime @param {any} bot @param {string} dshHome */
function buildBoundWorkspaceItem(runtime, bot, dshHome) {
  const bound = resolveBoundWorkspaceContext(runtime, bot, { dshHome });
  if (!bound) return null;
  return {
    id: bound.id,
    title: bound.title,
    path: bound.path ?? null,
    kind: bound.kind,
    source: 'bound',
    status: bound.needsRebind ? 'needs_rebind' : 'ok',
    isBound: true,
    isGitRepo: bound.kind === 'cloud' ? false : isGitRepoSync(bound.path),
    ...(bound.needsRebind ? { needsRebind: true, rebindReason: bound.rebindReason, error: bound.error } : {}),
  };
}

/** @param {any} raw */
function extractHandedRawFields(raw) {
  if (typeof raw === 'string') {
    return { candidatePath: raw.trim(), worktreeId: null, rawTitle: '', rawId: '', handedAt: null };
  }
  const obj = raw && typeof raw === 'object' ? raw : {};
  const candidatePath = String(obj.cwd ?? obj.path ?? obj.worktreeId ?? '').trim();
  const worktreeId = obj.worktreeId ? String(obj.worktreeId).trim() : null;
  const rawTitle = String(obj.title ?? obj.name ?? '').trim();
  const rawId = String(obj.id ?? '').trim();
  const handedAt = obj.handedAt ?? obj.at ?? null;
  return { candidatePath, worktreeId, rawTitle, rawId, handedAt };
}

/** @param {any} raw @param {string} dshHome @param {string[] | undefined} extraForbiddenRoots */
function normalizeHandedWorkspaceEntry(raw, dshHome, extraForbiddenRoots) {
  const { candidatePath, worktreeId, rawTitle, rawId, handedAt } = extractHandedRawFields(raw);
  if (!candidatePath) return null;
  const check = validateLocalWorkspaceCwd(candidatePath, { dshHome, extraForbiddenRoots });
  if (!check.ok) return null;
  const title = rawTitle || path.basename(check.canonicalPath) || check.canonicalPath;
  return {
    id: rawId || worktreeId || check.canonicalPath,
    title,
    path: check.canonicalPath,
    kind: 'workspace',
    source: 'handed',
    status: 'ok',
    isBound: false,
    isGitRepo: isGitRepoSync(check.canonicalPath),
    ...(worktreeId ? { worktreeId } : {}),
    ...(handedAt ? { updatedAt: handedAt } : {}),
  };
}

/** @param {any} bot @param {string} dshHome @param {string[] | undefined} extraForbiddenRoots */
function collectHandedWorkspaces(bot, dshHome, extraForbiddenRoots) {
  const rawList = Array.isArray(bot?.handedPairedWorkspaces) ? bot.handedPairedWorkspaces : [];
  /** @type {any[]} */
  const entries = [];
  for (const raw of rawList) {
    const item = normalizeHandedWorkspaceEntry(raw, dshHome, extraForbiddenRoots);
    if (item) entries.push(item);
  }
  return entries;
}

/** @param {any} runtime @param {string} dshHome @param {string[] | undefined} extraForbiddenRoots */
function collectRegistryWorkspaces(runtime, dshHome, extraForbiddenRoots) {
  const list = listRegisteredWorkspacesSync(runtime, { dshHome, extraForbiddenRoots });
  const sorted = [...list].sort((a, b) => toEpochMs(b.updatedAt) - toEpochMs(a.updatedAt));
  return sorted.map((ws) => ({
    id: ws.id,
    title: ws.title,
    path: ws.path ?? null,
    kind: ws.kind,
    source: 'registry',
    status: 'ok',
    isBound: false,
    isGitRepo: ws.kind === 'cloud' ? false : isGitRepoSync(ws.path),
    updatedAt: ws.updatedAt ?? null,
    createdAt: ws.createdAt ?? null,
    sessionCount: ws.sessionCount ?? 0,
  }));
}

/** @param {string} dshHome @param {string[] | undefined} extraForbiddenRoots */
function collectLegacyWorkspaces(dshHome, extraForbiddenRoots) {
  const entries = [];
  for (const leg of listLegacyProjectOptionsSync(dshHome)) {
    if (!leg.path) continue;
    const check = validateLocalWorkspaceCwd(leg.path, { dshHome, extraForbiddenRoots });
    if (!check.ok) continue;
    entries.push({
      id: leg.id,
      title: leg.title,
      path: check.canonicalPath,
      kind: 'project',
      source: 'legacy',
      status: 'ok',
      isBound: false,
      isGitRepo: isGitRepoSync(check.canonicalPath),
    });
  }
  return entries;
}

/** @param {any} item @param {string} needle */
function matchesWorkspaceQuery(item, needle) {
  const fields = [item.title, item.path, item.id, item.registryId, item.source, item.worktreeId];
  return fields.some((f) => typeof f === 'string' && f.toLowerCase().includes(needle));
}

/**
 * Synchronously collect known workspaces for a bot in priority order, deduplicated
 * by canonical realpath and validated against workspace boundaries.
 * @param {any} runtime
 * @param {any} bot
 * @param {{ query?: string, includeLegacy?: boolean, limit?: number, dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 */
export function collectKnownWorkspacesSync(runtime, bot, options = {}) {
  const { dshHome: hostDshHome } = unwrapCordisHost(runtime);
  const dshHome = String(options.dshHome ?? hostDshHome ?? process.env.DSH_HOME ?? '').trim();
  const extraForbiddenRoots = options.extraForbiddenRoots;
  const collector = createWorkspaceCollector();

  if (bot) {
    collector.add(buildBoundWorkspaceItem(runtime, bot, dshHome));
    for (const handed of collectHandedWorkspaces(bot, dshHome, extraForbiddenRoots)) {
      collector.add(handed);
    }
  }
  for (const reg of collectRegistryWorkspaces(runtime, dshHome, extraForbiddenRoots)) {
    collector.add(reg);
  }
  if (options.includeLegacy === true && dshHome) {
    for (const legacy of collectLegacyWorkspaces(dshHome, extraForbiddenRoots)) {
      collector.add(legacy);
    }
  }

  const needle = typeof options.query === 'string' ? options.query.trim().toLowerCase() : '';
  const filtered = needle ? collector.items.filter((item) => matchesWorkspaceQuery(item, needle)) : collector.items;
  const limit = Number.isFinite(Number(options.limit))
    ? Math.min(100, Math.max(1, Math.trunc(Number(options.limit))))
    : 30;
  return {
    workspaces: filtered.slice(0, limit),
    total: filtered.length,
    truncated: filtered.length > limit,
  };
}

/**
 * Build the read-only `bot_list_workspaces` tool definition.
 * @param {() => any} getRuntime
 * @param {{ resolveCallerBot: (runtime: any, exec: any) => any, makeTool: Function }} deps
 */
export function buildWorkspaceTools(getRuntime, { resolveCallerBot, makeTool }) {
  return [
    makeTool(
      'bot_list_workspaces',
      'List known local/cloud workspaces in 0ms (bound workspace first, then handed workspaces, Harness workspaceRegistry, and optional legacy projects). Always call this instead of scanning $HOME or /.',
      BOT_LIST_WORKSPACES_PARAMETERS,
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const refused = checkSensitiveTurnRefusal(exec);
        if (refused) return refused;
        const runtime = getRuntime();
        if (!runtime) return errOut('Bots runtime unavailable.');
        const caller = resolveCallerBot(runtime, exec);
        if (!caller?.bot) return errOut('Caller bot context unavailable.');
        const result = collectKnownWorkspacesSync(runtime, caller.bot, {
          query: typeof args?.query === 'string' ? args.query : '',
          includeLegacy: args?.includeLegacy === true,
          limit: args?.limit,
        });
        return okOut(JSON.stringify({
          ok: true,
          botId: caller.bot.id,
          ...result,
        }));
      },
    ),
  ];
}
