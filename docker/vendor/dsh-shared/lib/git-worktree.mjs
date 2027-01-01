/**
 * Deep Git worktree lifecycle manager for first-party vendored plugins.
 *
 * Exposes `createGitWorktreeManager(options)` with four domain primitives:
 * - `prepare`: hardened env + flags, named branch (`bot/<dispatchId>`), fail-closed
 *   on non-Git/unborn repos (never silently degrades to direct writes), authorized
 *   `.worktreeinclude` sync, and pre-dispatch dirty baseline capture for direct runs.
 * - `inspect`: non-destructive isolated-index diff (`utimes` racy-git safe) covering
 *   untracked files, `treeOid`/`candidateOid`, bound `(sourceOid, targetOid)`
 *   pollution-free `git merge-tree` preview, and pairwise peer conflict matrix.
 * - `merge`: pre-verifies clean target worktree/index, source candidate tree digest,
 *   and zero target-ref drift; executes native Git merge with automatic `merge --abort`
 *   on conflict.
 * - `reclaim`: removes worktree & branch and surfaces retryable failure payloads
 *   `{ ok: false, retryable: true, error, worktreePath, branchName }` without swallowing errors.
 */
import { lstat, mkdir, rm, unlink } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { canonicalIfExists, samePath, stripSafeLocalExtendedPrefix, withinPath } from './path-guard.mjs';
import {
  DEFAULT_BRANCH_PREFIX,
  GIT_HARDENED_ARGS,
  GIT_UNSET_KEYS,
  HEX_SHA_RE,
  WORKTREE_INCLUDE_FILE,
  canonicalDir,
  captureDirtyBaseline,
  createHardenedGitRunner,
  createWorktreeError,
  gitMainRepositoryRoot,
  gitRepositoryRoot,
  isDirectory,
  listGitWorktreePaths,
  messageOf,
  pathExists,
  safeBranchOrRefName,
  sanitizeGitEnv,
  syncWorktreeIncludeFiles,
} from './git-worktree-helpers.mjs';
import { inspectWorktreeOp, mergeWorktreeOp } from './git-worktree-ops.mjs';

export {
  DEFAULT_BRANCH_PREFIX,
  GIT_HARDENED_ARGS,
  GIT_UNSET_KEYS,
  WORKTREE_INCLUDE_FILE,
  captureDirtyBaseline,
  sanitizeGitEnv,
};

/** @param {string} raw */
function hasGitSegment(raw) {
  return resolve(raw)
    .split(/[\\/]+/)
    .some((seg) => seg.toLowerCase() === '.git');
}

/** @param {string | undefined} branchName @param {string | undefined} dispatchId */
function resolveTargetBranchName(branchName, dispatchId) {
  const raw = typeof branchName === 'string' && branchName.trim()
    ? branchName.trim()
    : (typeof dispatchId === 'string' && dispatchId.trim() ? `${DEFAULT_BRANCH_PREFIX}${dispatchId.trim()}` : '');
  const safe = safeBranchOrRefName(raw);
  if (!safe) {
    throw createWorktreeError('INVALID_BRANCH_NAME', `Invalid or missing branchName/dispatchId: "${raw}"`);
  }
  return safe;
}

/**
 * Validate repo, non-unborn HEAD, baseRef, branch name, and worktree target path for `prepare`.
 * @param {any} runGit
 * @param {string} canonicalRepoInput
 * @param {any} params
 */
async function validatePrepareTarget(runGit, canonicalRepoInput, params) {
  const repoRoot = await gitRepositoryRoot(runGit, canonicalRepoInput);
  if (!repoRoot) {
    throw createWorktreeError(
      'NOT_A_GIT_REPO',
      `Cannot prepare isolated worktree: "${canonicalRepoInput}" is not inside a Git repository.`,
    );
  }
  const headRes = await runGit(repoRoot, ['rev-parse', '--verify', 'HEAD'], { allowFailure: true });
  if (!headRes.ok || !HEX_SHA_RE.test(headRes.stdout)) {
    throw createWorktreeError(
      'UNBORN_REPOSITORY',
      `Cannot prepare isolated worktree: Git repository "${repoRoot}" has no commits yet (unborn HEAD).`,
    );
  }

  const rawBaseRef = typeof params.baseRef === 'string' && params.baseRef.trim() ? params.baseRef.trim() : 'HEAD';
  const validBaseRef = HEX_SHA_RE.test(rawBaseRef) ? rawBaseRef : safeBranchOrRefName(rawBaseRef);
  if (!validBaseRef) {
    throw createWorktreeError('INVALID_BASE_REF', `Invalid baseRef: "${rawBaseRef}"`);
  }
  const resolvedBase = await runGit(repoRoot, ['rev-parse', '--verify', `${validBaseRef}^{commit}`], { allowFailure: true });
  if (!resolvedBase.ok || !HEX_SHA_RE.test(resolvedBase.stdout)) {
    throw createWorktreeError('INVALID_BASE_REF', `Cannot resolve baseRef "${validBaseRef}" to a commit.`);
  }

  const branch = resolveTargetBranchName(params.branchName, params.dispatchId);
  const refFormat = await runGit(repoRoot, ['check-ref-format', `refs/heads/${branch}`], { allowFailure: true });
  if (!refFormat.ok) {
    throw createWorktreeError('INVALID_BRANCH_NAME', `"${branch}" is not a valid Git branch name.`);
  }

  const rawWorktreePath = typeof params.worktreePath === 'string' ? params.worktreePath.trim() : '';
  if (!rawWorktreePath || /[\0\r\n]/u.test(rawWorktreePath) || hasGitSegment(rawWorktreePath)) {
    throw createWorktreeError('INVALID_WORKTREE_PATH', `Invalid worktreePath: "${rawWorktreePath}"`);
  }
  const targetPath = stripSafeLocalExtendedPrefix(resolve(rawWorktreePath));
  if (samePath(repoRoot, targetPath)) {
    throw createWorktreeError('WORKTREE_CONFLICT', 'worktreePath must differ from repoRoot.');
  }

  return { repoRoot, baseCommit: resolvedBase.stdout.trim(), branch, targetPath };
}

/**
 * Resolve main repository root for `reclaim` from `repoInput` or `worktreePath`.
 * @param {any} runGit
 * @param {string} repoInput
 * @param {string | null} worktreePath
 */
async function resolveReclaimMainRoot(runGit, repoInput, worktreePath) {
  if (repoInput && (await isDirectory(repoInput))) {
    const root = await gitMainRepositoryRoot(runGit, repoInput);
    if (root) return root;
  }
  if (worktreePath && (await isDirectory(worktreePath))) {
    return gitMainRepositoryRoot(runGit, worktreePath);
  }
  return null;
}

/** @param {string} targetPath */
async function lstatOrNull(targetPath) {
  try {
    return await lstat(targetPath);
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null;
    throw error;
  }
}

/** @param {any} runGit @param {string | null} mainRoot @param {string} realTarget */
async function isRegisteredGitWorktree(runGit, mainRoot, realTarget) {
  if (!mainRoot) return false;
  const worktrees = await listGitWorktreePaths(runGit, mainRoot);
  for (const wt of worktrees.slice(1)) {
    const realWt = canonicalIfExists(wt) || wt;
    if (samePath(realWt, realTarget)) return true;
  }
  return false;
}

/** @param {string[]} managedRoots @param {string} realTarget */
function isStrictlyInsideAnyRoot(managedRoots, realTarget) {
  for (const root of managedRoots) {
    const realRoot = canonicalIfExists(root);
    if (!realRoot) continue;
    if (withinPath(realRoot, realTarget) && !samePath(realRoot, realTarget)) return true;
  }
  return false;
}

/**
 * Authorize an existing target path for reclaim before any Git or filesystem deletion:
 * 1. Reject symlinks.
 * 2. Reject canonical match to the main repository.
 * 3. Reject if the target belongs to a different Git repository than `mainRoot`.
 * 4. Allow if registered as a non-main Git worktree of `mainRoot`.
 * 5. Allow if canonically strictly inside one of `managedRoots`.
 * 6. Reject everything else.
 * @param {any} runGit
 * @param {string | null} mainRoot
 * @param {string} worktreePath
 * @param {string[]} managedRoots
 */
async function authorizeReclaimTarget(runGit, mainRoot, worktreePath, managedRoots) {
  const info = await lstatOrNull(worktreePath);
  if (!info) return { allowed: true, exists: false };
  if (info.isSymbolicLink()) {
    return { allowed: false, exists: true, error: `Refusing to reclaim symbolic link target: "${worktreePath}".` };
  }
  const realTarget = canonicalIfExists(worktreePath);
  if (!realTarget) {
    return { allowed: false, exists: true, error: `Refusing to reclaim unresolvable target: "${worktreePath}".` };
  }
  const realMainRoot = mainRoot ? (canonicalIfExists(mainRoot) || mainRoot) : null;
  if (realMainRoot && samePath(realMainRoot, realTarget)) {
    return { allowed: false, exists: true, error: 'Refusing to reclaim the main repository worktree.' };
  }
  if (await isRegisteredGitWorktree(runGit, mainRoot, realTarget)) {
    return { allowed: true, exists: true };
  }
  if (realMainRoot) {
    const targetTop = await gitRepositoryRoot(runGit, realTarget);
    const targetMainRoot = targetTop && isStrictlyInsideAnyRoot(managedRoots, canonicalIfExists(targetTop) || targetTop)
      ? await gitMainRepositoryRoot(runGit, realTarget)
      : null;
    const realTargetMain = targetMainRoot ? (canonicalIfExists(targetMainRoot) || targetMainRoot) : null;
    if (realTargetMain && !samePath(realMainRoot, realTargetMain)) {
      return { allowed: false, exists: true, error: `Refusing to reclaim worktree belonging to another repository: "${worktreePath}".` };
    }
  }
  if (isStrictlyInsideAnyRoot(managedRoots, realTarget)) {
    return { allowed: true, exists: true };
  }
  return { allowed: false, exists: true, error: `Refusing to reclaim unmanaged path: "${worktreePath}".` };
}

/**
 * Create a Git worktree manager encapsulating `prepare`, `inspect`, `merge`, and `reclaim`.
 * @param {{
 *   gitBin?: string,
 *   timeoutMs?: number,
 *   maxBuffer?: number,
 *   execGit?: (cwd: string, args: string[], opts: any) => Promise<any>,
 *   removeDir?: (targetPath: string) => Promise<void>,
 * }} [options]
 */
export function createGitWorktreeManager(options = {}) {
  const runGit = createHardenedGitRunner(options);
  const removeDirFn = typeof options.removeDir === 'function'
    ? options.removeDir
    : async (/** @type {string} */ targetPath) => {
      const info = await lstat(targetPath);
      if (info.isSymbolicLink()) await unlink(targetPath);
      else await rm(targetPath, { recursive: true, force: true });
    };

  /** @param {string} repoRoot @param {string} targetPath @param {string} branch @param {boolean} branchExistedBefore */
  async function rollbackFailedPrepare(repoRoot, targetPath, branch, branchExistedBefore) {
    await runGit(repoRoot, ['worktree', 'remove', '--force', '--', targetPath], { allowFailure: true }).catch(() => {
      /* Preserve original creation error during rollback. */
    });
    await runGit(repoRoot, ['worktree', 'prune'], { allowFailure: true }).catch(() => {
      /* Preserve original creation error during rollback. */
    });
    if (!branchExistedBefore) {
      await runGit(repoRoot, ['branch', '-D', '--', branch], { allowFailure: true }).catch(() => {
        /* Preserve original creation error during rollback. */
      });
    }
    if (await pathExists(targetPath)) {
      await removeDirFn(targetPath).catch(() => {
        /* Preserve original creation error during rollback. */
      });
    }
  }

  /**
   * Prepare an isolated Git worktree on a named branch (default `bot/<dispatchId>`),
   * or capture a pre-dispatch dirty baseline when `useWorktree === false`.
   * Explicitly throws on non-Git or unborn repositories when `useWorktree !== false`.
   * @param {{
   *   repoPath: string,
   *   worktreePath?: string,
   *   branchName?: string,
   *   dispatchId?: string,
   *   baseRef?: string,
   *   useWorktree?: boolean,
   *   includeGlobs?: string[],
   * }} params
   */
  async function prepare(params) {
    const repoPath = typeof params?.repoPath === 'string' ? params.repoPath.trim() : '';
    if (!repoPath || !(await isDirectory(repoPath))) {
      throw createWorktreeError('WORKSPACE_MISSING', `Repository path does not exist or is not a directory: "${repoPath}"`);
    }
    const canonicalRepoInput = await canonicalDir(repoPath);

    if (params.useWorktree === false) {
      const dirtyBaseline = await captureDirtyBaseline(canonicalRepoInput, options);
      return {
        ok: /** @type {const} */ (true),
        mode: /** @type {const} */ ('direct'),
        isolatedWorktree: false,
        cwd: canonicalRepoInput,
        repoRoot: dirtyBaseline.repoRoot,
        worktreePath: null,
        branchName: null,
        baseCommit: dirtyBaseline.headSha,
        reused: false,
        includedFiles: /** @type {string[]} */ ([]),
        dirtyBaseline,
      };
    }

    const { repoRoot, baseCommit, branch, targetPath } = await validatePrepareTarget(runGit, canonicalRepoInput, params);
    const existsOnDisk = await pathExists(targetPath);
    if (existsOnDisk) {
      const currentHead = await runGit(targetPath, ['rev-parse', '--abbrev-ref', 'HEAD'], { allowFailure: true });
      if (!currentHead.ok || currentHead.stdout !== branch) {
        throw createWorktreeError(
          'WORKTREE_CONFLICT',
          `Worktree path "${targetPath}" already exists and is not checked out on "${branch}".`,
        );
      }
      const reusedPath = await canonicalDir(targetPath);
      return {
        ok: /** @type {const} */ (true),
        mode: /** @type {const} */ ('worktree'),
        isolatedWorktree: true,
        cwd: reusedPath,
        repoRoot,
        worktreePath: reusedPath,
        branchName: branch,
        baseCommit,
        reused: true,
        includedFiles: /** @type {string[]} */ ([]),
        dirtyBaseline: null,
      };
    }

    const branchExists = (await runGit(repoRoot, ['show-ref', '--verify', '--quiet', `refs/heads/${branch}`], { allowFailure: true })).ok;
    await mkdir(dirname(targetPath), { recursive: true });
    try {
      const addArgs = branchExists
        ? ['worktree', 'add', '--', targetPath, branch]
        : ['worktree', 'add', '-b', branch, '--', targetPath, baseCommit];
      await runGit(repoRoot, addArgs);
      const checkedOut = await runGit(targetPath, ['rev-parse', '--abbrev-ref', 'HEAD'], { allowFailure: true });
      if (!checkedOut.ok || checkedOut.stdout !== branch) {
        throw createWorktreeError(
          'WORKTREE_CREATE_FAILED',
          `Created worktree is not on expected branch "${branch}" (got "${checkedOut.stdout || checkedOut.stderr}").`,
        );
      }
    } catch (error) {
      await rollbackFailedPrepare(repoRoot, targetPath, branch, branchExists);
      if (error && typeof error === 'object' && 'code' in error && String(error.code).startsWith('WORKTREE_')) {
        throw error;
      }
      throw createWorktreeError('WORKTREE_CREATE_FAILED', `Could not create worktree: ${messageOf(error)}`);
    }

    const canonicalWt = await canonicalDir(targetPath);
    const includedFiles = await syncWorktreeIncludeFiles(runGit, repoRoot, canonicalWt, params.includeGlobs || []);
    return {
      ok: /** @type {const} */ (true),
      mode: /** @type {const} */ ('worktree'),
      isolatedWorktree: true,
      cwd: canonicalWt,
      repoRoot,
      worktreePath: canonicalWt,
      branchName: branch,
      baseCommit,
      reused: false,
      includedFiles,
      dirtyBaseline: null,
    };
  }

  /** @param {string | null} mainRoot @param {string | null} worktreePath @param {boolean} force */
  async function removeWorktreeTarget(mainRoot, worktreePath, force) {
    if (!worktreePath || !(await pathExists(worktreePath))) return false;
    let gitError = '';
    if (mainRoot) {
      const args = force
        ? ['worktree', 'remove', '--force', '--', worktreePath]
        : ['worktree', 'remove', '--', worktreePath];
      const res = await runGit(mainRoot, args, { allowFailure: true });
      if (res.ok && !(await pathExists(worktreePath))) return true;
      gitError = res.stderr || res.stdout || '';
    }
    if (!force && gitError) {
      throw new Error(`Could not remove worktree "${worktreePath}": ${gitError}`);
    }
    await removeDirFn(worktreePath);
    if (await pathExists(worktreePath)) {
      throw new Error(`Worktree directory still exists after removal: "${worktreePath}"${gitError ? ` (${gitError})` : ''}`);
    }
    return true;
  }

  /** @param {string | null} mainRoot @param {string | null} branchName @param {boolean} force @param {string} repoInput */
  async function deleteBranchTarget(mainRoot, branchName, force, repoInput) {
    if (!branchName) return false;
    if (!mainRoot) {
      if (repoInput && !(await pathExists(repoInput))) return false;
      throw new Error(`Cannot delete branch "${branchName}": Git repository not found.`);
    }
    const exists = await runGit(mainRoot, ['show-ref', '--verify', '--quiet', `refs/heads/${branchName}`], { allowFailure: true });
    if (!exists.ok) return false;
    const delRes = await runGit(mainRoot, ['branch', force ? '-D' : '-d', '--', branchName], { allowFailure: true });
    if (!delRes.ok) {
      throw new Error(`Could not delete branch "${branchName}": ${delRes.stderr || delRes.stdout || `exit ${delRes.code}`}`);
    }
    return true;
  }

  /**
   * Reclaim a worktree directory and/or branch. Never silently swallows cleanup failures:
   * returns `{ ok: false, retryable: true, error, worktreePath, branchName }` for durable retry,
   * and rejects unmanaged targets with `code: 'WORKTREE_NOT_MANAGED'`, `retryable: false`.
   * @param {{ repoPath?: string, worktreePath?: string, branchName?: string, managedRoots?: string[], force?: boolean }} params
   */
  async function reclaim(params) {
    const wtRaw = typeof params?.worktreePath === 'string' ? params.worktreePath.trim() : '';
    const branch = typeof params?.branchName === 'string' ? params.branchName.trim() : '';
    const repoInput = typeof params?.repoPath === 'string' ? params.repoPath.trim() : '';
    const force = params?.force !== false;
    const managedRoots = Array.isArray(params?.managedRoots)
      ? params.managedRoots.filter((r) => typeof r === 'string' && r.trim())
      : [];
    const worktreePath = wtRaw ? stripSafeLocalExtendedPrefix(resolve(wtRaw)) : null;
    const branchName = branch || null;

    if (!worktreePath && !branchName) {
      return { ok: true, removed: false, branchDeleted: false, worktreePath: null, branchName: null };
    }

    try {
      const mainRoot = await resolveReclaimMainRoot(runGit, repoInput, worktreePath);
      if (worktreePath) {
        const auth = await authorizeReclaimTarget(runGit, mainRoot, worktreePath, managedRoots);
        if (!auth.allowed) {
          return {
            ok: false,
            retryable: false,
            code: 'WORKTREE_NOT_MANAGED',
            error: auth.error || `Refusing to reclaim unmanaged path: "${worktreePath}".`,
            worktreePath,
            branchName,
          };
        }
      }
      const removed = await removeWorktreeTarget(mainRoot, worktreePath, force);
      if (mainRoot) await runGit(mainRoot, ['worktree', 'prune'], { allowFailure: true });
      const branchDeleted = await deleteBranchTarget(mainRoot, branchName, force, repoInput);
      return { ok: true, removed, branchDeleted, worktreePath, branchName };
    } catch (error) {
      return { ok: false, retryable: true, error: messageOf(error), worktreePath, branchName };
    }
  }

  return {
    prepare,
    inspect: (/** @type {Parameters<typeof inspectWorktreeOp>[1]} */ params) => inspectWorktreeOp(runGit, params),
    merge: (/** @type {Parameters<typeof mergeWorktreeOp>[1]} */ params) => mergeWorktreeOp(runGit, params),
    reclaim,
  };
}
