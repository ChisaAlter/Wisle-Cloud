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
import os from 'node:os';
import path from 'node:path';
import { validateWorkspaceBoundary } from 'dsh-shared/lib/workspace-access.mjs';
import { botsRootDir, isWhaleV1Path } from './fs-home.js';
import { readCordisService, unwrapCordisHost } from './cordis-service.js';

const SAFE_LEGACY_ID_RE = /^[A-Za-z0-9._-]+$/u;

/** @param {string} value */
export function normalizeComparePath(value) {
  const resolved = path.resolve(value);
  let canonical = resolved;
  try {
    canonical = fs.realpathSync.native(resolved);
  } catch {
    canonical = resolved;
  }
  return process.platform === 'win32' ? canonical.toLowerCase() : canonical;
}

/** @param {string} dshHome @param {string[] | undefined} extraForbiddenRoots */
function buildForbiddenRoots(dshHome, extraForbiddenRoots) {
  const roots = Array.isArray(extraForbiddenRoots) ? [...extraForbiddenRoots] : [];
  if (dshHome) {
    try { roots.push(botsRootDir(dshHome)); } catch { /* Ignore invalid dshHome. */ }
  }
  return roots;
}

/**
 * Validate a local workspace directory against boundary, `$DSH_HOME`, bots root,
 * `os.tmpdir()` root, and v1 whale isolation policies.
 * @param {string} rawPath
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 * @returns {{ ok: true, canonicalPath: string } | { ok: false, reason: string, code: string, error: string }}
 */
export function validateLocalWorkspaceCwd(rawPath, options = {}) {
  const dshHome = String(options.dshHome ?? '').trim();
  const boundary = validateWorkspaceBoundary(rawPath, {
    dshHome,
    extraForbiddenRoots: buildForbiddenRoots(dshHome, options.extraForbiddenRoots),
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
  if (normalizeComparePath(canonicalPath) === normalizeComparePath(os.tmpdir())) {
    return {
      ok: false,
      reason: 'high_risk_path',
      code: 'tmpdir_root_denied',
      error: `Refusing broad temporary root directory as workspace: ${canonicalPath}`,
    };
  }
  if (isWhaleV1Path(dshHome || null, canonicalPath)) {
    return {
      ok: false,
      reason: 'high_risk_path',
      code: 'whale_v1_isolated',
      error: `Access to v1 whale directory is prohibited for v2 bots: ${canonicalPath}`,
    };
  }
  try {
    if (!fs.statSync(canonicalPath).isDirectory()) {
      return { ok: false, reason: 'path_missing', code: 'not_directory', error: `Not a directory: ${canonicalPath}` };
    }
  } catch {
    return { ok: false, reason: 'path_missing', code: 'path_missing', error: `Directory missing: ${canonicalPath}` };
  }
  return { ok: true, canonicalPath };
}

/** @param {string} rawPath @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} options */
function validateLocalWorkspaceDir(rawPath, options = {}) {
  return validateLocalWorkspaceCwd(rawPath, options);
}

/** @param {any} ws */
function extractSessionCount(ws) {
  if (Number.isFinite(Number(ws?.sessionCount))) return Math.max(0, Math.trunc(Number(ws.sessionCount)));
  if (Array.isArray(ws?.sessionIds)) return ws.sessionIds.length;
  if (Array.isArray(ws?.sessions)) return ws.sessions.length;
  return 0;
}

/** @param {any} ws */
function normalizeRegisteredWorkspace(ws) {
  const base = normalizeWorkspaceEntry(ws);
  if (!base) return null;
  return {
    ...base,
    updatedAt: ws.updatedAt ?? null,
    createdAt: ws.createdAt ?? null,
    sessionCount: extractSessionCount(ws),
  };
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
    needsRebind: /** @type {const} */ (true),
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
      needsRebind: /** @type {const} */ (false),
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
    needsRebind: /** @type {const} */ (false),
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
    needsRebind: /** @type {const} */ (false),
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
      source: 'cloud', status: /** @type {const} */ ('bound'), needsRebind: /** @type {const} */ (false),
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
    source: 'local', status: /** @type {const} */ ('bound'), needsRebind: /** @type {const} */ (false),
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

  const { ctx, dshHome: hostDshHome } = unwrapCordisHost(runtimeOrCtx);
  const dshHome = String(options.dshHome ?? hostDshHome ?? process.env.DSH_HOME ?? '').trim();
  const boundaryOpts = { dshHome, extraForbiddenRoots: options.extraForbiddenRoots };

  const wsMatches = findWorkspaceRegistryMatches(readCordisService(ctx, 'workspaceRegistry'), bindingId);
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
 * Resolve the canonical local directory for a bot's bound workspace, or `null`
 * if unbound, cloud-only, missing, or failing workspace boundary validation.
 * @param {any} runtimeOrCtx
 * @param {any} botOrBindingId
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 * @returns {string | null}
 */
export function resolveDefaultLocalBoundCwd(runtimeOrCtx, botOrBindingId, options = {}) {
  const bound = resolveBoundWorkspaceContext(runtimeOrCtx, botOrBindingId, options);
  if (!bound || bound.needsRebind || bound.kind === 'cloud' || !bound.path) return null;
  const { dshHome: hostDshHome } = unwrapCordisHost(runtimeOrCtx);
  const dshHome = String(options.dshHome ?? hostDshHome ?? process.env.DSH_HOME ?? '').trim();
  const checked = validateLocalWorkspaceCwd(bound.path, { dshHome, extraForbiddenRoots: options.extraForbiddenRoots });
  return checked.ok ? checked.canonicalPath : null;
}

/**
 * Format the prompt delivered when taking over an isolated worktree, always
 * retaining `worktreeId` even when a custom takeover prompt is supplied.
 * @param {string} worktreeId
 * @param {string | null | undefined} [customPrompt]
 */
export function formatTakeOverPrompt(worktreeId, customPrompt) {
  const id = String(worktreeId ?? '').trim();
  const custom = typeof customPrompt === 'string' ? customPrompt.trim() : '';
  if (!custom) {
    return `已将工作区 \`${id}\` 移交给你负责。请先了解当前仓库状态并回报。`;
  }
  return id && !custom.includes(id) ? `已将工作区 \`${id}\` 移交给你负责。\n${custom}` : custom;
}

/**
 * Synchronously read Harness `workspaceRegistry`, filtering `bot-ws:*`, validating
 * local boundaries, and preserving `updatedAt`, `createdAt`, and `sessionCount`.
 * @param {any} hostCtx
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 */
export function listRegisteredWorkspacesSync(hostCtx, options = {}) {
  const { ctx, dshHome: hostDshHome } = unwrapCordisHost(hostCtx);
  const wsReg = readCordisService(ctx, 'workspaceRegistry');
  const dshHome = String(options.dshHome ?? hostDshHome ?? process.env.DSH_HOME ?? '').trim();
  if (!wsReg || typeof wsReg.list !== 'function') return [];
  /** @type {Map<string, NonNullable<ReturnType<typeof normalizeRegisteredWorkspace>>>} */
  const byId = new Map();
  try {
    const list = wsReg.list() ?? [];
    for (const ws of Array.isArray(list) ? list : []) {
      const opt = normalizeRegisteredWorkspace(ws);
      if (!opt || byId.has(opt.id)) continue;
      if (opt.kind !== 'cloud' && opt.path) {
        const check = validateLocalWorkspaceCwd(opt.path, { dshHome, extraForbiddenRoots: options.extraForbiddenRoots });
        if (!check.ok) continue;
        byId.set(opt.id, { ...opt, path: check.canonicalPath });
      } else {
        byId.set(opt.id, opt);
      }
    }
  } catch {
    return [];
  }
  return [...byId.values()];
}

/**
 * Keep registry workspaces distinct from read-only project archives.
 * Preserves the exact `{ id, title, path, kind }` shape for `bots.projects.list`.
 * @param {any} hostCtx
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 */
export async function listBindableWorkspaces(hostCtx, options = {}) {
  /** @type {Map<string, { id: string, title: string, path: string | null, kind: 'cloud' | 'workspace' | 'project', hasLegacy?: boolean }>} */
  const byId = new Map();
  const { dshHome: hostDshHome } = unwrapCordisHost(hostCtx);
  const dshHome = String(options.dshHome ?? hostDshHome ?? process.env.DSH_HOME ?? '').trim();
  for (const ws of listRegisteredWorkspacesSync(hostCtx, { ...options, dshHome })) {
    byId.set(ws.id, { id: ws.id, title: ws.title, path: ws.path, kind: ws.kind });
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
export function listLegacyProjectOptionsSync(dshHome) {
  if (!dshHome) return [];
  const root = path.join(dshHome, 'projects');
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return [];
  }
  const options = [];
  for (const entry of entries) {
    const id = entry.name;
    if (!entry.isDirectory() || !SAFE_LEGACY_ID_RE.test(id)) continue;
    const file = path.join(root, id, 'project.json');
    try {
      if (!fs.lstatSync(file).isFile()) continue;
      const legacy = parseLegacyProjectObject(JSON.parse(fs.readFileSync(file, 'utf8')), id);
      if (legacy.malformed) continue;
      options.push({ id, title: legacy.title, path: legacy.rawPath, kind: /** @type {const} */ ('project') });
    } catch {
      // Ignore a single missing or malformed archive; the others remain available.
    }
  }
  return options;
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
