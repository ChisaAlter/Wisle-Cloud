/**
 * Shared worktree path boundary and managed-root helpers for Bots RPC handlers,
 * task-deck worktree operations, and worktree cleanup runners.
 */
import fs from 'node:fs';
import path from 'node:path';

export const ISOLATED_WORKTREE_MARKERS = Object.freeze(['.agents/worktrees', '.agent-worktrees']);

/** @param {string} target */
export function resolveCanonicalPath(target) {
  const resolved = path.resolve(target);
  let cursor = resolved;
  /** @type {string[]} */
  const missingSegments = [];
  for (let depth = 0; depth < 64; depth += 1) {
    try {
      const real = fs.realpathSync.native(cursor);
      const joined = missingSegments.length > 0 ? path.join(real, ...missingSegments.reverse()) : real;
      return process.platform === 'win32' ? joined.toLowerCase() : joined;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) break;
      missingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/** @param {string} targetPath */
export function isSymlinkPath(targetPath) {
  try {
    return fs.lstatSync(path.resolve(targetPath)).isSymbolicLink();
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return false;
    throw error;
  }
}

/** @param {string} root @param {string} target */
export function isStrictlyInsideDir(root, target) {
  const normRoot = resolveCanonicalPath(root);
  const normTarget = resolveCanonicalPath(target);
  const rel = path.relative(normRoot, normTarget);
  return Boolean(rel) && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

/** @param {string} candidatePath */
export function inferRepoRootFromSubagentWorktreePath(candidatePath) {
  const normalized = path.resolve(candidatePath).replace(/\\/gu, '/');
  for (const marker of ISOLATED_WORKTREE_MARKERS) {
    const token = `/${marker}/`;
    const idx = normalized.lastIndexOf(token);
    if (idx > 0) return path.resolve(normalized.slice(0, idx));
  }
  return null;
}

/**
 * Verify `worktreePath` lives inside an isolated worktree pool or canonically matches
 * a tracked DB/runtime worktree record, and never points at `repoRoot`.
 * @param {string} worktreePath
 * @param {string | null} repoRoot
 * @param {string | null} metaRoot
 * @param {string | null} trackedWorktreePath
 */
export function isAllowedIsolatedWorktreePath(worktreePath, repoRoot, metaRoot, trackedWorktreePath) {
  const canonicalWt = resolveCanonicalPath(worktreePath);
  if (repoRoot && resolveCanonicalPath(repoRoot) === canonicalWt) return false;
  if (trackedWorktreePath && resolveCanonicalPath(trackedWorktreePath) === canonicalWt) {
    return true;
  }
  if (metaRoot && isStrictlyInsideDir(path.join(metaRoot, 'worktrees'), worktreePath)) {
    return true;
  }
  const inferred = inferRepoRootFromSubagentWorktreePath(worktreePath);
  if (!inferred || resolveCanonicalPath(inferred) === canonicalWt) return false;
  if (repoRoot && resolveCanonicalPath(repoRoot) !== resolveCanonicalPath(inferred)) return false;
  return ISOLATED_WORKTREE_MARKERS.some((m) => isStrictlyInsideDir(path.join(inferred, m), worktreePath));
}

/**
 * Return managed directories eligible for residual worktree cleanup:
 * always `<metaRoot>/worktrees` (when `metaRoot` is provided), plus the two
 * subagent worktree roots for the repository inferred from a **tracked**
 * `worktreePath`. Callers MUST pass `null` for untracked caller-supplied paths.
 * @param {string | null | undefined} metaRoot
 * @param {string | null | undefined} [trackedWorktreePath]
 * @returns {string[]}
 */
export function managedWorktreeRoots(metaRoot, trackedWorktreePath = null) {
  /** @type {string[]} */
  const roots = [];
  /** @type {Set<string>} */
  const seen = new Set();
  const push = (/** @type {string} */ candidate) => {
    const resolved = path.resolve(candidate);
    const key = resolveCanonicalPath(resolved);
    if (!seen.has(key)) {
      seen.add(key);
      roots.push(resolved);
    }
  };
  if (typeof metaRoot === 'string' && metaRoot.trim()) {
    push(path.join(metaRoot.trim(), 'worktrees'));
  }
  if (typeof trackedWorktreePath === 'string' && trackedWorktreePath.trim()) {
    const inferredRepo = inferRepoRootFromSubagentWorktreePath(trackedWorktreePath.trim());
    if (inferredRepo) {
      for (const marker of ISOLATED_WORKTREE_MARKERS) {
        push(path.join(inferredRepo, marker));
      }
    }
  }
  return roots;
}

/**
 * Authorize an existing target path for removal in the injected-execGit branch:
 * rejects symlinks, rejects the main repo root, and requires strict containment in `managedRoots`.
 * @param {string} targetPath
 * @param {string | null} repoRoot
 * @param {string[]} managedRoots
 */
export function authorizeManagedRemovalTarget(targetPath, repoRoot, managedRoots) {
  if (isSymlinkPath(targetPath)) {
    return { allowed: false, error: `Refusing to reclaim symbolic link target: "${targetPath}".` };
  }
  const realTarget = resolveCanonicalPath(targetPath);
  if (repoRoot && resolveCanonicalPath(repoRoot) === realTarget) {
    return { allowed: false, error: 'Refusing to reclaim the main repository worktree.' };
  }
  if (!managedRoots.some((root) => isStrictlyInsideDir(root, targetPath))) {
    return { allowed: false, error: `Refusing to reclaim unmanaged path: "${targetPath}".` };
  }
  return { allowed: true };
}
