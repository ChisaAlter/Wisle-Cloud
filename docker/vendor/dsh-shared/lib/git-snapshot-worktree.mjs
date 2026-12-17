/**
 * Worktree probe, isolated worktree creation/removal, snapshot restore, and
 * CAS ref release operations for `vendor/dsh-shared/lib/git-snapshot-core.mjs`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  HEX_SHA_RE,
  assertNoSymlinkContainment,
  buildNoFilterEnv,
  buildSnapshotRefName,
  canonicalPathKey,
  computeIsolatedTrees,
  createSnapshotError,
  ensureInfoExcludeEntry,
  execGitHardened,
  listWorktreeEntries,
  normalizeSnapshotId,
  parsePorcelainZ,
  resolveOptionalHeadSha,
  resolveRepoDirs,
  runGitHardened,
  safeGitRefName,
  updateSnapshotLedger,
} from './git-snapshot-exec.mjs';

/**
 * Evaluate 4D fingerprint or baseSha match against current repository state.
 * @param {{ headSha: string | null, indexTreeSha: string, worktreeTreeSha: string, statusHash: string }} fingerprint
 * @param {boolean} clean
 * @param {string[]} conflictingFiles
 * @param {{ expectedFingerprint?: { headSha: string | null, indexTreeSha: string, worktreeTreeSha: string, statusHash: string }, expectedBaseSha?: string | null }} options
 */
export function evaluateProbeMatch(fingerprint, clean, conflictingFiles, options = {}) {
  const expFp = options.expectedFingerprint;
  const expBase = options.expectedBaseSha;
  const baseMatch = !expBase || fingerprint.headSha === expBase;
  if (expFp) {
    const fpMatch = expFp.headSha === fingerprint.headSha
      && expFp.indexTreeSha === fingerprint.indexTreeSha
      && expFp.worktreeTreeSha === fingerprint.worktreeTreeSha
      && expFp.statusHash === fingerprint.statusHash;
    return {
      untouched: fpMatch,
      canCleanApply: fpMatch && baseMatch,
      reason: fpMatch ? 'fingerprint-matched' : 'fingerprint-changed',
    };
  }
  if (!baseMatch) {
    return { untouched: false, canCleanApply: false, reason: 'head-sha-mismatch' };
  }
  return {
    untouched: clean,
    canCleanApply: clean && conflictingFiles.length === 0,
    reason: clean ? 'clean' : 'dirty-worktree',
  };
}

/**
 * Compute 4D workspace fingerprint and probe untouched status without mutating `.git/index`.
 * @param {{
 *   repoPath: string,
 *   expectedFingerprint?: { headSha: string | null, indexTreeSha: string, worktreeTreeSha: string, statusHash: string },
 *   expectedBaseSha?: string | null,
 *   files?: string[],
 *   gitBin?: string,
 * }} options
 */
export async function probeUntouchedCore(options) {
  if (!options || typeof options.repoPath !== 'string' || !options.repoPath.trim()) {
    throw createSnapshotError('VALIDATION_ERROR', 'probeUntouchedCore requires repoPath');
  }
  const repoCwd = path.resolve(options.repoPath.trim());
  if (fs.existsSync(repoCwd) && fs.lstatSync(repoCwd).isSymbolicLink()) {
    throw createSnapshotError('SYMLINK_FORBIDDEN', `repoPath must not be a symlink: ${repoCwd}`);
  }
  const gitBin = options.gitBin;
  const { gitDir } = await resolveRepoDirs(repoCwd, gitBin);
  const repoReal = fs.realpathSync.native(repoCwd);
  const currentHeadSha = await resolveOptionalHeadSha(repoCwd, gitBin);
  const noFilterEnv = await buildNoFilterEnv(repoCwd, {}, gitBin);
  const statusRes = await execGitHardened(repoCwd, ['status', '--porcelain=v1', '-z', '-uall'], {
    binary: true,
    env: noFilterEnv,
    gitBin,
  });
  const parsedStatus = parsePorcelainZ(statusRes.stdoutBuffer);
  const { indexTreeSha, worktreeTreeSha } = await computeIsolatedTrees(repoCwd, gitDir, true, {
    gitBin,
    noFilterEnv,
  });
  const fingerprint = {
    headSha: currentHeadSha,
    indexTreeSha,
    worktreeTreeSha,
    statusHash: parsedStatus.statusHash,
  };
  const normalizedTargetFiles = Array.isArray(options.files)
    ? options.files.map((f) => {
      const resolved = assertNoSymlinkContainment(repoCwd, path.resolve(repoCwd, String(f)), 'probe file');
      return path.relative(repoReal, resolved).replaceAll('\\', '/');
    })
    : [];
  const clean = parsedStatus.dirtyFiles.length === 0;
  const conflictingFiles = normalizedTargetFiles.length > 0
    ? parsedStatus.dirtyFiles.filter((dirty) => normalizedTargetFiles.includes(dirty))
    : [...parsedStatus.dirtyFiles];
  const verdict = evaluateProbeMatch(fingerprint, clean, conflictingFiles, options);
  return {
    untouched: verdict.untouched,
    clean,
    canCleanApply: verdict.canCleanApply,
    currentHeadSha,
    dirtyFiles: parsedStatus.dirtyFiles,
    conflictingFiles,
    fingerprint,
    reason: verdict.reason,
  };
}

/**
 * Create or reuse an isolated worktree under `worktreeRoot`, rejecting symlinks/junctions
 * and registering `<commonDir>/info/exclude` when `worktreeRoot` resides inside the repo.
 * @param {{
 *   repoPath: string,
 *   worktreeRoot: string,
 *   worktreeId: string,
 *   baseRef?: string,
 *   gitBin?: string,
 * }} options
 */
export async function ensureIsolatedWorktreeCore(options) {
  if (!options || typeof options.repoPath !== 'string' || typeof options.worktreeRoot !== 'string') {
    throw createSnapshotError('VALIDATION_ERROR', 'ensureIsolatedWorktreeCore requires repoPath and worktreeRoot');
  }
  const repoCwd = path.resolve(options.repoPath.trim());
  const rootDir = path.resolve(options.worktreeRoot.trim());
  const worktreeId = normalizeSnapshotId(options.worktreeId, 'worktreeId');
  const gitBin = options.gitBin;

  const targetPath = assertNoSymlinkContainment(rootDir, path.join(rootDir, worktreeId), 'worktree target');
  if (canonicalPathKey(targetPath) === canonicalPathKey(repoCwd)) {
    throw createSnapshotError('WORKTREE_CONFLICT', 'Worktree path must differ from source repository');
  }
  const { commonDir, topLevel } = await resolveRepoDirs(repoCwd, gitBin);
  ensureInfoExcludeEntry(commonDir, topLevel, rootDir);

  const existingWorktrees = await listWorktreeEntries(repoCwd, gitBin);
  const targetKey = canonicalPathKey(targetPath);
  const alreadyRegistered = existingWorktrees.some((entry) => entry.key === targetKey);
  if (alreadyRegistered && fs.existsSync(targetPath)) {
    const headSha = await resolveOptionalHeadSha(targetPath, gitBin);
    return { worktreeId, worktreePath: targetPath, created: false, headSha };
  }
  if (fs.existsSync(targetPath)) {
    throw createSnapshotError('WORKTREE_CONFLICT', `Path exists and is not a registered worktree: ${targetPath}`);
  }

  const rawRef = typeof options.baseRef === 'string' && options.baseRef.trim() ? options.baseRef.trim() : 'HEAD';
  const validRef = HEX_SHA_RE.test(rawRef) ? rawRef : safeGitRefName(rawRef);
  if (!validRef) {
    throw createSnapshotError('VALIDATION_ERROR', `Invalid baseRef: ${rawRef}`);
  }

  const noFilterEnv = await buildNoFilterEnv(repoCwd, {}, gitBin);
  await execGitHardened(repoCwd, ['worktree', 'add', '--detach', targetPath, validRef], { env: noFilterEnv, gitBin });
  const headSha = await resolveOptionalHeadSha(targetPath, gitBin);
  return { worktreeId, worktreePath: targetPath, created: true, headSha };
}

/** @param {string} targetCwd @param {Record<string, any>} options */
async function unpackOptionalPackfile(targetCwd, options) {
  let packBuf = options.packBuffer;
  if (!packBuf && typeof options.packPath === 'string' && options.packPath.trim()) {
    packBuf = await fs.promises.readFile(options.packPath.trim());
  }
  if (packBuf === undefined || packBuf === null) return;
  if (!Buffer.isBuffer(packBuf) || packBuf.length < 12) {
    throw createSnapshotError('VALIDATION_ERROR', 'Invalid handoff packBuffer');
  }
  if (options.expectedBundleSha256) {
    const actualHash = crypto.createHash('sha256').update(packBuf).digest('hex');
    if (actualHash !== options.expectedBundleSha256) {
      throw createSnapshotError('HANDOFF_DIGEST_MISMATCH', 'Handoff packfile SHA-256 mismatch');
    }
  }
  await execGitHardened(targetCwd, ['unpack-objects', '-q'], { input: packBuf, gitBin: options.gitBin });
}

/** @param {Record<string, any>} options */
function resolveCommitSpecFromOptions(options) {
  if (typeof options.snapshotCommitSha === 'string' && HEX_SHA_RE.test(options.snapshotCommitSha.trim())) {
    return options.snapshotCommitSha.trim();
  }
  if (typeof options.refName === 'string') {
    const validRef = safeGitRefName(options.refName);
    if (validRef) return validRef;
  }
  throw createSnapshotError('VALIDATION_ERROR', 'restoreToWorktree requires snapshotCommitSha or refName');
}

/**
 * Apply snapshot commit tree & index parents into `targetCwd` without executing hooks/filters.
 * @param {string} targetCwd
 * @param {string} commitSha
 * @param {boolean} preserveStaged
 * @param {string | undefined} gitBin
 */
async function applySnapshotParents(targetCwd, commitSha, preserveStaged, gitBin) {
  const parentsLine = (await execGitHardened(targetCwd, ['rev-list', '--parents', '-n', '1', commitSha], { gitBin })).stdout.trim();
  const parts = parentsLine.split(/\s+/).filter(Boolean);
  const parent1 = parts.length >= 3 ? parts[1] : null;
  const parent2 = parts.length >= 3 ? parts[2] : (parts.length === 2 ? parts[1] : null);
  const noFilterEnv = await buildNoFilterEnv(targetCwd, {}, gitBin);
  if (parent1 && await resolveOptionalHeadSha(targetCwd, gitBin) !== parent1) {
    await execGitHardened(targetCwd, ['checkout', '--detach', parent1], { env: noFilterEnv, gitBin });
  }
  await execGitHardened(targetCwd, ['read-tree', '--reset', '-u', commitSha], { env: noFilterEnv, gitBin });
  // Restore just the index. Mixed/soft resets would move a checked-out
  // branch through a synthetic commit, and require detaching even at the
  // exact same base. read-tree also works for a still-unborn HEAD.
  const indexTree = preserveStaged && parent2 ? parent2 : parent1;
  await execGitHardened(targetCwd, indexTree
    ? ['read-tree', '--reset', indexTree]
    : ['read-tree', '--empty'], { env: noFilterEnv, gitBin });
  return parent1;
}

/**
 * Restore a snapshot (packfile + commit SHA or ref) into a target worktree while
 * preserving staged vs unstaged vs untracked split, with hooks & filters disabled.
 * @param {{
 *   targetWorktreePath: string,
 *   snapshotCommitSha?: string,
 *   refName?: string,
 *   packBuffer?: Buffer,
 *   packPath?: string,
 *   expectedBundleSha256?: string,
 *   expectedFingerprint?: { headSha: string | null, indexTreeSha: string, worktreeTreeSha: string, statusHash: string },
 *   expectedBaseSha?: string | null,
 *   requireUntouched?: boolean,
 *   preserveStaged?: boolean,
 *   gitBin?: string,
 * }} options
 */
export async function restoreToWorktreeCore(options) {
  if (!options || typeof options.targetWorktreePath !== 'string' || !options.targetWorktreePath.trim()) {
    throw createSnapshotError('VALIDATION_ERROR', 'restoreToWorktreeCore requires targetWorktreePath');
  }
  const targetCwd = path.resolve(options.targetWorktreePath.trim());
  const gitBin = options.gitBin;
  if (fs.lstatSync(targetCwd).isSymbolicLink()) {
    throw createSnapshotError('SYMLINK_FORBIDDEN', `targetWorktreePath must not be a symlink: ${targetCwd}`);
  }
  await resolveRepoDirs(targetCwd, gitBin);

  if (options.requireUntouched !== false) {
    const probe = await probeUntouchedCore({
      repoPath: targetCwd,
      expectedFingerprint: options.expectedFingerprint,
      expectedBaseSha: options.expectedBaseSha,
      gitBin,
    });
    if (!probe.canCleanApply) {
      throw createSnapshotError(
        'HANDOFF_TARGET_MODIFIED',
        `Refusing handoff restore onto modified/mismatched worktree (${probe.reason})`,
        { probe },
      );
    }
  }

  await unpackOptionalPackfile(targetCwd, options);
  const commitSpec = resolveCommitSpecFromOptions(options);
  const resolved = await execGitHardened(targetCwd, ['rev-parse', '--verify', `${commitSpec}^{commit}`], { gitBin });
  const commitSha = resolved.stdout.trim();
  const headSha = await applySnapshotParents(targetCwd, commitSha, options.preserveStaged !== false, gitBin);

  return {
    ok: /** @type {const} */ (true),
    applied: /** @type {const} */ (true),
    targetWorktreePath: targetCwd,
    snapshotCommitSha: commitSha,
    headSha,
  };
}

/** @param {string} repoCwd @param {string} refName @param {string | null} expectedOid @param {string | undefined} gitBin */
async function deleteRefWithCas(repoCwd, refName, expectedOid, gitBin) {
  const liveRes = await runGitHardened(repoCwd, ['rev-parse', '--verify', '--quiet', refName], { gitBin });
  if (liveRes.code !== 0 || !HEX_SHA_RE.test(liveRes.stdout.trim())) return false;
  const liveOid = liveRes.stdout.trim();
  if (expectedOid && liveOid !== expectedOid) {
    throw createSnapshotError(
      'SNAPSHOT_REF_CONFLICT',
      `Ref ${refName} moved from expected ${expectedOid} to ${liveOid}; refusing non-CAS delete`,
      { refName, expectedOid, actualOid: liveOid },
    );
  }
  const casOid = expectedOid || liveOid;
  const delRes = await runGitHardened(repoCwd, ['update-ref', '-d', refName, casOid], { gitBin });
  if (delRes.code !== 0) {
    throw createSnapshotError(
      'SNAPSHOT_REF_CONFLICT',
      `CAS delete failed for ${refName} (${casOid}): ${delRes.stderr.trim() || 'ref modified concurrently'}`,
      { refName, expectedOid: casOid },
    );
  }
  return true;
}

/**
 * Release a captured snapshot ref using expected-OID CAS deletion.
 * @param {{
 *   repoPath: string,
 *   snapshotId: string,
 *   domain?: 'handoff' | 'subagent-seed',
 *   expectedOid?: string,
 *   packPath?: string,
 *   gitBin?: string,
 * }} options
 */
export async function releaseSnapshotCore(options) {
  if (!options || typeof options.repoPath !== 'string' || !options.repoPath.trim()) {
    throw createSnapshotError('VALIDATION_ERROR', 'releaseSnapshotCore requires repoPath');
  }
  const repoCwd = path.resolve(options.repoPath.trim());
  const refName = buildSnapshotRefName(options.snapshotId, options.domain || 'handoff');
  const gitBin = options.gitBin;
  const { commonDir } = await resolveRepoDirs(repoCwd, gitBin);

  const expectedOid = typeof options.expectedOid === 'string' && options.expectedOid.trim()
    ? options.expectedOid.trim()
    : null;
  if (expectedOid && !HEX_SHA_RE.test(expectedOid)) {
    throw createSnapshotError('VALIDATION_ERROR', `Invalid expectedOid: ${expectedOid}`);
  }

  const released = await deleteRefWithCas(repoCwd, refName, expectedOid, gitBin);
  try {
    updateSnapshotLedger(commonDir, refName, null);
  } catch {
    // Best-effort ledger cleanup.
  }

  if (typeof options.packPath === 'string' && options.packPath.trim()) {
    try {
      await fs.promises.rm(options.packPath.trim(), { force: true });
    } catch {
      // Ignore missing pack file.
    }
  }
  return { ok: /** @type {const} */ (true), released, refName };
}

/**
 * Safely remove a registered isolated worktree (never the main repo itself).
 * @param {{ repoPath: string, worktreePath: string, force?: boolean, gitBin?: string }} options
 */
export async function removeIsolatedWorktreeCore(options) {
  if (!options || typeof options.repoPath !== 'string' || typeof options.worktreePath !== 'string') {
    throw createSnapshotError('VALIDATION_ERROR', 'removeIsolatedWorktreeCore requires repoPath and worktreePath');
  }
  const repoCwd = path.resolve(options.repoPath.trim());
  const worktreeCwd = path.resolve(options.worktreePath.trim());
  const gitBin = options.gitBin;

  if (canonicalPathKey(repoCwd) === canonicalPathKey(worktreeCwd)) {
    throw createSnapshotError('WORKTREE_CONFLICT', 'Refusing to remove the main repository worktree');
  }
  const entries = await listWorktreeEntries(repoCwd, gitBin);
  if (!entries.some((entry) => entry.key === canonicalPathKey(worktreeCwd))) {
    throw createSnapshotError('WORKTREE_NOT_FOUND', `Path is not a registered worktree of repo: ${worktreeCwd}`);
  }
  const args = options.force ? ['worktree', 'remove', '--force', worktreeCwd] : ['worktree', 'remove', worktreeCwd];
  await execGitHardened(repoCwd, args, { gitBin });
  await execGitHardened(repoCwd, ['worktree', 'prune'], { gitBin });
  return { ok: /** @type {const} */ (true), removed: /** @type {const} */ (true), worktreePath: worktreeCwd };
}
