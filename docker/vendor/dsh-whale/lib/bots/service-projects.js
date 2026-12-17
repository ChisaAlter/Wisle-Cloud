/**
 * Workspace binding & listing helpers for `BotsService` and prompt assembly.
 * Resolves bound workspaces strictly via:
 *   1. Harness `workspaceRegistry`
 *   2. `cloud:` workspace identifiers
 *   3. Local directories validated by `validateWorkspaceBoundary`
 *   4. Read-only legacy `$DSH_HOME/projects/<id>/project.json`
 *
 * On ID collision, missing directory, high-risk path, or unresolved ID,
 * preserves the Bot record and marks `{ status: 'needs_rebind', needsRebind: true }`
 * without ever silently falling back to an arbitrary CWD.
 */
import fs from 'node:fs';
import path from 'node:path';
import { validateWorkspaceBoundary } from 'dsh-shared/lib/workspace-access.mjs';

const SAFE_LEGACY_ID_RE = /^[A-Za-z0-9._-]+$/u;

/** @param {any} ctx @param {string} key */
function getCtxService(ctx, key) {
  if (!ctx) return null;
  if (typeof ctx.get === 'function') {
    const val = ctx.get(key);
    if (val !== undefined && val !== null) return val;
  }
  return ctx[key] ?? null;
}

/** @param {string} value */
function normalizeComparePath(value) {
  const resolved = path.resolve(value);
  let canonical = resolved;
  try {
    canonical = fs.realpathSync.native(resolved);
  } catch {
    canonical = resolved;
  }
  return process.platform === 'win32' ? canonical.toLowerCase() : canonical;
}

/**
 * @param {string} rawPath
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} options
 * @returns {{ ok: true, canonicalPath: string } | { ok: false, reason: string, code: string, error: string }}
 */
function validateLocalWorkspaceDir(rawPath, options = {}) {
  const boundary = validateWorkspaceBoundary(rawPath, {
    dshHome: options.dshHome || '',
    extraForbiddenRoots: options.extraForbiddenRoots,
  });
  if (!boundary.ok) {
    const isMissing = boundary.code === 'workspace_not_found' || boundary.code === 'not_a_directory';
    return {
      ok: false,
      reason: isMissing ? 'path_missing' : 'high_risk_path',
      code: boundary.code || 'workspace_boundary_denied',
      error: boundary.reason || 'Workspace path violates boundary policy.',
    };
  }
  const canonicalPath = boundary.canonicalPath;
  try {
    const stat = fs.statSync(canonicalPath);
    if (!stat.isDirectory()) {
      return { ok: false, reason: 'path_missing', code: 'not_directory', error: `Not a directory: ${canonicalPath}` };
    }
  } catch {
    return { ok: false, reason: 'path_missing', code: 'path_missing', error: `Directory missing: ${canonicalPath}` };
  }
  return { ok: true, canonicalPath };
}

/** @param {any} ws */
function normalizeWorkspaceEntry(ws) {
  if (!ws || typeof ws !== 'object') return null;
  const rawPath = ws.path ?? ws.cwd ?? null;
  const dirPath = typeof rawPath === 'string' && rawPath.trim() ? rawPath.trim() : null;
  const id = String(ws.id ?? dirPath ?? '').trim();
  if (!id || id.startsWith('bot-ws:')) return null;
  const isCloud = id.startsWith('cloud:') || ws.kind === 'cloud';
  const title = String(ws.name ?? ws.title ?? (dirPath ? path.basename(dirPath) : id)).trim() || id;
  return {
    id,
    title,
    path: dirPath,
    kind: /** @type {'cloud' | 'workspace'} */ (isCloud ? 'cloud' : 'workspace'),
  };
}

/** @param {any} wsReg @param {string} bindingId */
function findWorkspaceRegistryMatches(wsReg, bindingId) {
  if (!wsReg) return [];
  /** @type {Array<ReturnType<typeof normalizeWorkspaceEntry>>} */
  const matches = [];
  /** @type {Set<string>} */
  const seenKeys = new Set();
  const push = (/** @type {any} */ raw) => {
    const entry = normalizeWorkspaceEntry(raw);
    if (!entry) return;
    const key = `${entry.id}\0${entry.path ?? ''}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    matches.push(entry);
  };
  if (typeof wsReg.get === 'function') {
    try { push(wsReg.get(bindingId)); } catch { /* Ignore registry lookup failure. */ }
  }
  if (typeof wsReg.list === 'function') {
    try {
      const list = wsReg.list() ?? [];
      for (const item of Array.isArray(list) ? list : []) {
        const id = String(item?.id ?? '').trim();
        const itemPath = String(item?.path ?? item?.cwd ?? '').trim();
        if (id === bindingId || (itemPath && itemPath === bindingId)) push(item);
      }
    } catch { /* Ignore registry list failure. */ }
  }
  return matches.filter(Boolean);
}

/** @param {any} raw @param {string} id */
function parseLegacyProjectObject(raw, id) {
  if (!raw || typeof raw !== 'object') {
    return { exists: true, malformed: true, id, title: id, rawPath: null, goal: null };
  }
  const pathCandidates = [raw.canonicalWorkingDirectory, raw.workspace, raw.path, raw.dir, raw.cwd];
  const rawPath = pathCandidates.find((v) => typeof v === 'string' && v.trim())?.trim() ?? null;
  const fallbackTitle = rawPath ? path.basename(rawPath) : id;
  const title = String(raw.title ?? raw.name ?? fallbackTitle).trim() || id;
  const goal = typeof raw.goal === 'string' && raw.goal.trim() ? raw.goal.trim() : null;
  return { exists: true, malformed: false, id, title, rawPath, goal, tasks: Array.isArray(raw.tasks) ? raw.tasks : [] };
}

/** @param {string} dshHome @param {string} id */
export function readLegacyProjectJson(dshHome, id) {
  if (!dshHome || !SAFE_LEGACY_ID_RE.test(id) || id === '.' || id === '..') {
    return /** @type {const} */ ({ exists: false });
  }
  const filePath = path.join(dshHome, 'projects', id, 'project.json');
  try {
    if (!fs.lstatSync(filePath, { throwIfNoEntry: false })?.isFile()) return /** @type {const} */ ({ exists: false });
    return parseLegacyProjectObject(JSON.parse(fs.readFileSync(filePath, 'utf8')), id);
  } catch {
    return { exists: true, malformed: true, id, title: id, rawPath: null, goal: null };
  }
}

/** @param {string} id @param {string} title @param {string} rebindReason @param {string} source @param {string | null} [error] */
function makeNeedsRebindContext(id, title, rebindReason, source, error = null) {
  return {
    id,
    title: title || id,
    path: null,
    goal: null,
    kind: /** @type {const} */ ('workspace'),
    source,
    status: /** @type {const} */ ('needs_rebind'),
    needsRebind: true,
    rebindReason,
    ...(error ? { error } : {}),
  };
}

/** @param {any} wsMatch @param {any} legacy */
function hasRegistryLegacyCollision(wsMatch, legacy) {
  if (!wsMatch || !legacy?.exists || legacy.malformed || !wsMatch.path || !legacy.rawPath) return false;
  return normalizeComparePath(wsMatch.path) !== normalizeComparePath(legacy.rawPath);
}

/** @param {any} wsMatch @param {{ dshHome: string, extraForbiddenRoots?: string[] }} opts */
function resolveMatchedRegistryWorkspace(wsMatch, opts) {
  if (wsMatch.kind === 'cloud') {
    return {
      id: wsMatch.id,
      title: wsMatch.title,
      path: null,
      goal: null,
      kind: /** @type {const} */ ('cloud'),
      source: 'workspaceRegistry',
      status: /** @type {const} */ ('bound'),
      needsRebind: false,
    };
  }
  if (!wsMatch.path) {
    return makeNeedsRebindContext(wsMatch.id, wsMatch.title, 'path_missing', 'workspaceRegistry', 'Workspace has no local path.');
  }
  const checked = validateLocalWorkspaceDir(wsMatch.path, opts);
  if (!checked.ok) {
    return makeNeedsRebindContext(wsMatch.id, wsMatch.title, checked.reason, 'workspaceRegistry', checked.error);
  }
  return {
    id: wsMatch.id,
    title: wsMatch.title,
    path: checked.canonicalPath,
    goal: null,
    kind: /** @type {const} */ ('workspace'),
    source: 'workspaceRegistry',
    status: /** @type {const} */ ('bound'),
    needsRebind: false,
  };
}

/** @param {any} legacy @param {string} bindingId @param {{ dshHome: string, extraForbiddenRoots?: string[] }} opts */
function resolveLegacyProjectContext(legacy, bindingId, opts) {
  if (legacy.malformed) {
    return makeNeedsRebindContext(bindingId, bindingId, 'legacy_metadata_corrupt', 'legacy_project_json', 'Malformed legacy project.json.');
  }
  if (!legacy.rawPath) {
    return makeNeedsRebindContext(bindingId, legacy.title, 'path_missing', 'legacy_project_json', 'Legacy project has no working directory.');
  }
  const checked = validateLocalWorkspaceDir(legacy.rawPath, opts);
  if (!checked.ok) {
    return makeNeedsRebindContext(bindingId, legacy.title, checked.reason, 'legacy_project_json', checked.error);
  }
  return {
    id: bindingId,
    title: legacy.title,
    path: checked.canonicalPath,
    goal: legacy.goal,
    kind: /** @type {const} */ ('workspace'),
    source: 'legacy_project_json',
    status: /** @type {const} */ ('bound'),
    needsRebind: false,
  };
}

/** @param {any} botOrBindingId */
function extractBindingId(botOrBindingId) {
  const rawId = typeof botOrBindingId === 'string'
    ? botOrBindingId
    : (botOrBindingId?.projectId ?? botOrBindingId?.workspaceId ?? '');
  return typeof rawId === 'string' ? rawId.trim() : '';
}

/** @param {any[]} wsMatches @param {any} legacy @param {string} bindingId */
function detectWorkspaceIdCollision(wsMatches, legacy, bindingId) {
  if (wsMatches.length > 1) {
    const distinct = new Set(wsMatches.map((m) => (m?.path ? normalizeComparePath(m.path) : m?.id)));
    if (distinct.size > 1) {
      return makeNeedsRebindContext(bindingId, wsMatches[0]?.title || bindingId, 'id_collision', 'workspaceRegistry', 'Multiple workspaces share this binding ID.');
    }
  }
  const wsMatch = wsMatches[0] ?? null;
  if (hasRegistryLegacyCollision(wsMatch, legacy)) {
    return makeNeedsRebindContext(bindingId, wsMatch.title, 'id_collision', 'workspaceRegistry', 'Workspace registry ID collides with legacy project metadata pointing to a different path.');
  }
  return null;
}

/** @param {string} bindingId @param {{ dshHome: string, extraForbiddenRoots?: string[] }} boundaryOpts */
function resolveCloudOrAbsoluteBinding(bindingId, boundaryOpts) {
  if (bindingId.startsWith('cloud:')) {
    return {
      id: bindingId, title: bindingId.slice('cloud:'.length) || bindingId,
      path: null, goal: null, kind: /** @type {const} */ ('cloud'),
      source: 'cloud', status: /** @type {const} */ ('bound'), needsRebind: false,
    };
  }
  if (!path.isAbsolute(bindingId)) return null;
  const checked = validateLocalWorkspaceDir(bindingId, boundaryOpts);
  if (!checked.ok) {
    return makeNeedsRebindContext(bindingId, path.basename(bindingId) || bindingId, checked.reason, 'local', checked.error);
  }
  return {
    id: bindingId, title: path.basename(checked.canonicalPath) || bindingId,
    path: checked.canonicalPath, goal: null, kind: /** @type {const} */ ('workspace'),
    source: 'local', status: /** @type {const} */ ('bound'), needsRebind: false,
  };
}

/**
 * Resolve the bound workspace context for a Bot without touching any external project plugin.
 * Order: `workspaceRegistry` -> `cloud:` -> validated local dir -> read-only `$DSH_HOME/projects/<id>/project.json`.
 * Never falls back silently to an arbitrary CWD; marks `{ status: 'needs_rebind', needsRebind: true }` instead.
 *
 * @param {any} runtimeOrCtx
 * @param {any} botOrBindingId
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 */
export function resolveBoundWorkspaceContext(runtimeOrCtx, botOrBindingId, options = {}) {
  const bindingId = extractBindingId(botOrBindingId);
  if (!bindingId) return null;

  const ctx = runtimeOrCtx?.ctx ?? runtimeOrCtx ?? null;
  const dshHome = String(options.dshHome ?? runtimeOrCtx?.dshHome ?? process.env.DSH_HOME ?? '').trim();
  const boundaryOpts = { dshHome, extraForbiddenRoots: options.extraForbiddenRoots };

  const wsMatches = findWorkspaceRegistryMatches(getCtxService(ctx, 'workspaceRegistry'), bindingId);
  const legacy = readLegacyProjectJson(dshHome, bindingId);
  const collision = detectWorkspaceIdCollision(wsMatches, legacy, bindingId);
  if (collision) return collision;
  if (wsMatches[0]) return resolveMatchedRegistryWorkspace(wsMatches[0], boundaryOpts);

  const direct = resolveCloudOrAbsoluteBinding(bindingId, boundaryOpts);
  if (direct) return direct;
  if (legacy.exists) return resolveLegacyProjectContext(legacy, bindingId, boundaryOpts);

  return makeNeedsRebindContext(bindingId, bindingId, 'not_found', 'unresolved', `Bound workspace not found: ${bindingId}`);
}

/**
 * Keep registry workspaces distinct from read-only project archives.
 * @param {any} hostCtx
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 */
export async function listBindableWorkspaces(hostCtx, options = {}) {
  /** @type {Map<string, { id: string, title: string, path: string | null, kind: 'cloud' | 'workspace' | 'project', hasLegacy?: boolean }>} */
  const byId = new Map();
  const wsReg = getCtxService(hostCtx, 'workspaceRegistry');
  const dshHome = String(options.dshHome ?? process.env.DSH_HOME ?? '').trim();
  if (wsReg && typeof wsReg.list === 'function') {
    try {
      const list = wsReg.list() ?? [];
      for (const ws of Array.isArray(list) ? list : []) {
        const opt = normalizeWorkspaceEntry(ws);
        if (!opt || byId.has(opt.id)) continue;
        if (opt.kind !== 'cloud' && opt.path) {
          const check = validateWorkspaceBoundary(opt.path, { dshHome, extraForbiddenRoots: options.extraForbiddenRoots });
          if (!check.ok) continue;
          byId.set(opt.id, { ...opt, path: check.canonicalPath });
        } else {
          byId.set(opt.id, opt);
        }
      }
    } catch {
      // Ignore workspace registry read errors.
    }
  }
  const workspaces = [...byId.values()];
  const projects = new Map(byId);
  for (const legacy of await listLegacyProjectOptions(dshHome)) {
    const existing = byId.get(legacy.id);
    projects.set(legacy.id, existing ? { ...existing, hasLegacy: true } : legacy);
  }
  return { workspaces, projects: [...projects.values()] };
}

/** @param {string} dshHome */
async function listLegacyProjectOptions(dshHome) {
  if (!dshHome) return [];
  const root = path.join(dshHome, 'projects');
  let entries;
  try {
    entries = await fs.promises.readdir(root, { withFileTypes: true });
  } catch {
    return []; // A missing archive must not hide current workspaces.
  }
  const options = [];
  for (const entry of entries) {
    const id = entry.name;
    if (!entry.isDirectory() || !SAFE_LEGACY_ID_RE.test(id)) continue;
    const file = path.join(root, id, 'project.json');
    try {
      if (!(await fs.promises.lstat(file)).isFile()) continue;
      const legacy = parseLegacyProjectObject(JSON.parse(await fs.promises.readFile(file, 'utf8')), id);
      if (legacy.malformed) continue;
      options.push({ id, title: legacy.title, path: legacy.rawPath, kind: /** @type {const} */ ('project') });
    } catch {
      // Ignore a single missing or malformed archive; the others remain available.
    }
  }
  return options;
}
