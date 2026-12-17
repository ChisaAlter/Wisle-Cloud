/**
 * Shell-independent, cloud-free Git workspace snapshot & isolated worktree core.
 *
 * Pure Node.js leaf package inside `vendor/dsh-shared` with ZERO Electron,
 * `src/`, or cloud-service dependencies. Re-exports low-level hardened exec
 * and worktree helpers alongside base negotiation and snapshot capture.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_PACK_MAX_BYTES,
  HEX_SHA_RE,
  atomicWriteSync,
  buildNoFilterEnv,
  buildSnapshotRefName,
  computeIsolatedTrees,
  createSnapshotError,
  execGitHardened,
  isPathInside,
  normalizeSnapshotId,
  parsePorcelainZ,
  readSnapshotLedger,
  resolveOptionalHeadSha,
  resolveRepoDirs,
  runGitHardened,
  syntheticCommitEnv,
  updateSnapshotLedger,
} from './git-snapshot-exec.mjs';
import { releaseSnapshotCore } from './git-snapshot-worktree.mjs';

export {
  DEFAULT_GIT_TIMEOUT_MS,
  DEFAULT_PACK_MAX_BYTES,
  GIT_SAFE_PREFIX,
  HANDOFF_REF_PREFIX,
  HEX_SHA_RE,
  SAFE_SNAPSHOT_ID_RE,
  SUBAGENT_SEED_REF_PREFIX,
  VALID_REF_DOMAINS,
  assertNoSymlinkContainment,
  buildCleanGitEnv,
  buildNoFilterEnv,
  buildSnapshotRefName,
  canonicalPathKey,
  computeIsolatedTrees,
  createSnapshotError,
  ensureInfoExcludeEntry,
  execGitHardened,
  hasGitDirSegment,
  isPathInside,
  listWorktreeEntries,
  normalizeSnapshotId,
  parsePorcelainZ,
  readSnapshotLedger,
  resolveOptionalHeadSha,
  resolveRepoDirs,
  runGitHardened,
  safeGitRefName,
  syntheticCommitEnv,
} from './git-snapshot-exec.mjs';

export {
  ensureIsolatedWorktreeCore,
  evaluateProbeMatch,
  probeUntouchedCore,
  releaseSnapshotCore,
  removeIsolatedWorktreeCore,
  restoreToWorktreeCore,
} from './git-snapshot-worktree.mjs';

/**
 * Count commits reachable from `headSha` excluding `baseSha`.
 * @param {string} repoCwd
 * @param {string | null} baseSha
 * @param {string} headSha
 * @param {string} [gitBin]
 */
async function countCommitsSince(repoCwd, baseSha, headSha, gitBin) {
  const revRange = baseSha ? `${baseSha}..${headSha}` : headSha;
  const res = await runGitHardened(repoCwd, ['rev-list', '--count', revRange], { gitBin });
  if (res.code !== 0) return 0;
  const parsed = Number.parseInt(res.stdout.trim(), 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

/** @param {string} repoCwd @param {string | null} headSha @param {unknown} rawBase @param {string | undefined} gitBin */
async function negotiateExplicitBase(repoCwd, headSha, rawBase, gitBin) {
  if (rawBase === null) {
    const count = headSha ? await countCommitsSince(repoCwd, null, headSha, gitBin) : 0;
    return { baseSha: null, mode: /** @type {const} */ ('full'), unpushedCommitCount: count };
  }
  const requestedBase = typeof rawBase === 'string' ? rawBase.trim() : '';
  if (!HEX_SHA_RE.test(requestedBase)) {
    throw createSnapshotError('VALIDATION_ERROR', `Invalid baseSha: ${String(rawBase)}`);
  }
  const verified = await execGitHardened(repoCwd, ['rev-parse', '--verify', `${requestedBase}^{commit}`], { gitBin });
  const baseSha = verified.stdout.trim();
  const count = headSha ? await countCommitsSince(repoCwd, baseSha, headSha, gitBin) : 0;
  return { baseSha, mode: /** @type {const} */ ('explicit'), unpushedCommitCount: count };
}

/** @param {string} repoCwd @param {string} headSha @param {string[]} candidates @param {string | undefined} gitBin */
async function negotiateTargetCommonBase(repoCwd, headSha, candidates, gitBin) {
  /** @type {string[]} */
  const localKnown = [];
  for (const rawSha of candidates) {
    if (typeof rawSha !== 'string' || !HEX_SHA_RE.test(rawSha.trim())) continue;
    const check = await runGitHardened(repoCwd, ['rev-parse', '--verify', '--quiet', `${rawSha.trim()}^{commit}`], { gitBin });
    if (check.code === 0 && HEX_SHA_RE.test(check.stdout.trim())) localKnown.push(check.stdout.trim());
  }
  if (localKnown.includes(headSha)) {
    return { baseSha: headSha, mode: /** @type {const} */ ('target-common'), unpushedCommitCount: 0 };
  }
  let bestBase = null;
  let bestCount = Infinity;
  for (const known of localKnown) {
    const mb = await runGitHardened(repoCwd, ['merge-base', headSha, known], { gitBin });
    if (mb.code !== 0 || !HEX_SHA_RE.test(mb.stdout.trim())) continue;
    const cand = mb.stdout.trim();
    const dist = await countCommitsSince(repoCwd, cand, headSha, gitBin);
    if (dist < bestCount) {
      bestCount = dist;
      bestBase = cand;
    }
  }
  if (bestBase) {
    return { baseSha: bestBase, mode: /** @type {const} */ ('target-common'), unpushedCommitCount: bestCount };
  }
  const fullCount = await countCommitsSince(repoCwd, null, headSha, gitBin);
  return { baseSha: null, mode: /** @type {const} */ ('full'), unpushedCommitCount: fullCount };
}

/** @param {string} repoCwd @param {string} headSha @param {string | undefined} gitBin */
async function negotiateUpstreamBase(repoCwd, headSha, gitBin) {
  const upstream = await runGitHardened(repoCwd, ['rev-parse', '--verify', '--quiet', '@{upstream}'], { gitBin });
  if (upstream.code === 0 && HEX_SHA_RE.test(upstream.stdout.trim())) {
    const mb = await runGitHardened(repoCwd, ['merge-base', headSha, upstream.stdout.trim()], { gitBin });
    if (mb.code === 0 && HEX_SHA_RE.test(mb.stdout.trim())) {
      const baseSha = mb.stdout.trim();
      const count = await countCommitsSince(repoCwd, baseSha, headSha, gitBin);
      return { baseSha, mode: /** @type {const} */ ('upstream-merge-base'), unpushedCommitCount: count };
    }
  }
  const fullCount = await countCommitsSince(repoCwd, null, headSha, gitBin);
  return { baseSha: null, mode: /** @type {const} */ ('full'), unpushedCommitCount: fullCount };
}

/**
 * Negotiate the pack exclusion base SHA so local unpushed commits are included
 * when target lacks local `HEAD`.
 * @param {string} repoCwd
 * @param {string | null} headSha
 * @param {{ baseSha?: string | null, negotiateBase?: boolean, targetKnownCommits?: string[], gitBin?: string }} [options]
 */
export async function negotiatePackBase(repoCwd, headSha, options = {}) {
  const gitBin = options.gitBin;
  const rawBase = options.baseSha;
  const hasExplicitBase = Object.prototype.hasOwnProperty.call(options, 'baseSha')
    && rawBase !== undefined
    && !(typeof rawBase === 'string' && !rawBase.trim());
  if (hasExplicitBase) {
    return negotiateExplicitBase(repoCwd, headSha, rawBase, gitBin);
  }
  if (Array.isArray(options.targetKnownCommits) && options.targetKnownCommits.length > 0 && headSha) {
    return negotiateTargetCommonBase(repoCwd, headSha, options.targetKnownCommits, gitBin);
  }
  if (options.negotiateBase && headSha) {
    return negotiateUpstreamBase(repoCwd, headSha, gitBin);
  }
  return { baseSha: headSha, mode: /** @type {const} */ ('head'), unpushedCommitCount: 0 };
}

/** @param {string} repoCwd @param {string[]} dirtyFiles */
function measureDirtyBytes(repoCwd, dirtyFiles) {
  let total = 0;
  for (const rel of dirtyFiles) {
    const full = path.resolve(repoCwd, rel);
    if (!isPathInside(repoCwd, full)) continue;
    try {
      const st = fs.lstatSync(full);
      if (st.isFile()) total += st.size;
    } catch {
      // Deleted files contribute 0 bytes.
    }
  }
  return total;
}

/** @param {string} repoCwd @param {string[]} dirtyFiles @param {{ maxDirtyFiles?: number, maxDirtyBytes?: number }} options */
function enforceDirtyLimits(repoCwd, dirtyFiles, options) {
  if (Number.isFinite(options.maxDirtyFiles) && dirtyFiles.length > Number(options.maxDirtyFiles)) {
    throw createSnapshotError(
      'WORKTREE_DIRTY_TOO_LARGE',
      `Dirty file count ${dirtyFiles.length} exceeds limit ${options.maxDirtyFiles}`,
      { dirtyFileCount: dirtyFiles.length, maxDirtyFiles: options.maxDirtyFiles },
    );
  }
  if (Number.isFinite(options.maxDirtyBytes)) {
    const dirtyBytes = measureDirtyBytes(repoCwd, dirtyFiles);
    if (dirtyBytes > Number(options.maxDirtyBytes)) {
      throw createSnapshotError(
        'WORKTREE_DIRTY_TOO_LARGE',
        `Dirty file total bytes ${dirtyBytes} exceeds limit ${options.maxDirtyBytes}`,
        { dirtyBytes, maxDirtyBytes: options.maxDirtyBytes },
      );
    }
  }
}

/** @param {string} repoCwd @param {string} snapshotCommitSha @param {string | null} baseSha @param {Record<string, any>} options @param {NodeJS.ProcessEnv} [noFilterEnv] */
async function buildPackStream(repoCwd, snapshotCommitSha, baseSha, options, noFilterEnv) {
  if (options.emitPack === false) {
    return { packBuffer: Buffer.alloc(0), bundleSha256: '' };
  }
  const packInput = baseSha ? `${snapshotCommitSha}\n^${baseSha}\n` : `${snapshotCommitSha}\n`;
  const packRes = await execGitHardened(
    repoCwd,
    ['pack-objects', '--revs', '--delta-base-offset', '--stdout', '-q'],
    {
      input: packInput,
      binary: true,
      env: noFilterEnv,
      maxBytes: options.maxPackBytes ?? DEFAULT_PACK_MAX_BYTES,
      gitBin: options.gitBin,
    },
  );
  const packBuffer = packRes.stdoutBuffer;
  if (packBuffer.length < 12 || packBuffer.subarray(0, 4).toString('ascii') !== 'PACK') {
    throw createSnapshotError('HANDOFF_PACK_FAILED', 'git pack-objects did not produce a valid PACK stream');
  }
  const bundleSha256 = crypto.createHash('sha256').update(packBuffer).digest('hex');
  if (typeof options.packOutPath === 'string' && options.packOutPath.trim()) {
    atomicWriteSync(options.packOutPath.trim(), packBuffer, 0o600);
  }
  return { packBuffer, bundleSha256 };
}

/** @param {string} repoCwd @param {string} refName @param {string | undefined} gitBin */
async function readOptionalRefOid(repoCwd, refName, gitBin) {
  const res = await runGitHardened(repoCwd, ['rev-parse', '--verify', '--quiet', refName], { gitBin });
  if (res.code !== 0) return null;
  const oid = res.stdout.trim();
  return HEX_SHA_RE.test(oid) ? oid : null;
}

/** @param {string} repoCwd @param {string} refName @param {string} newOid @param {string | null} prevOid @param {boolean} overwrite @param {string | undefined} gitBin */
async function writeSnapshotRefCas(repoCwd, refName, newOid, prevOid, overwrite, gitBin) {
  if (!overwrite && prevOid) {
    throw createSnapshotError('SNAPSHOT_REF_EXISTS', `Snapshot ref already exists: ${refName}`, { refName, existingOid: prevOid });
  }
  const oldArg = overwrite && prevOid ? prevOid : '';
  const updateRes = await runGitHardened(repoCwd, ['update-ref', refName, newOid, oldArg], { gitBin });
  if (updateRes.code === 0) return;
  if (!overwrite) {
    const liveOid = await readOptionalRefOid(repoCwd, refName, gitBin);
    if (liveOid) {
      throw createSnapshotError('SNAPSHOT_REF_EXISTS', `Snapshot ref already exists: ${refName}`, { refName, existingOid: liveOid });
    }
  }
  throw createSnapshotError(
    overwrite && prevOid ? 'SNAPSHOT_REF_CONFLICT' : 'GIT_COMMAND_FAILED',
    `git update-ref failed (${updateRes.code}): ${updateRes.stderr.trim() || updateRes.stdout.trim() || 'unknown error'}`,
  );
}

/** @param {string} repoCwd @param {string} commonDir @param {string} refName @param {string} newOid @param {string | null} prevOid @param {Record<string, any> | null} prevLedgerRecord @param {string | undefined} gitBin */
async function rollbackSnapshotWrite(repoCwd, commonDir, refName, newOid, prevOid, prevLedgerRecord, gitBin) {
  const rollbackArgs = prevOid
    ? ['update-ref', refName, prevOid, newOid]
    : ['update-ref', '-d', refName, newOid];
  await runGitHardened(repoCwd, rollbackArgs, { gitBin }).catch(() => {
    // Best-effort CAS rollback of snapshot ref on failure.
  });
  try {
    updateSnapshotLedger(commonDir, refName, prevLedgerRecord);
  } catch {
    // Best-effort ledger rollback.
  }
}

/**
 * Capture a lossless snapshot of HEAD + staged index + unstaged + untracked changes
 * without mutating `.git/index`, `HEAD`, or the working tree.
 * @param {{
 *   repoPath: string,
 *   snapshotId: string,
 *   domain?: 'handoff' | 'subagent-seed',
 *   ownerId?: string,
 *   overwrite?: boolean,
 *   baseSha?: string | null,
 *   negotiateBase?: boolean,
 *   targetKnownCommits?: string[],
 *   includeUntracked?: boolean,
 *   emitPack?: boolean,
 *   packOutPath?: string,
 *   maxPackBytes?: number,
 *   maxDirtyFiles?: number,
 *   maxDirtyBytes?: number,
 *   gitBin?: string,
 * }} options
 */
export async function captureSnapshotCore(options) {
  if (!options || typeof options.repoPath !== 'string' || !options.repoPath.trim()) {
    throw createSnapshotError('VALIDATION_ERROR', 'captureSnapshotCore requires repoPath');
  }
  const repoCwd = path.resolve(options.repoPath.trim());
  if (fs.existsSync(repoCwd) && fs.lstatSync(repoCwd).isSymbolicLink()) {
    throw createSnapshotError('SYMLINK_FORBIDDEN', `repoPath must not be a symlink: ${repoCwd}`);
  }
  const domain = options.domain || 'handoff';
  const snapshotId = normalizeSnapshotId(options.snapshotId, 'snapshotId');
  const refName = buildSnapshotRefName(snapshotId, domain);
  const overwrite = options.overwrite === true;
  const ownerId = typeof options.ownerId === 'string' && options.ownerId.trim() ? options.ownerId.trim() : `pid:${process.pid}`;
  const gitBin = options.gitBin;

  const { gitDir, commonDir } = await resolveRepoDirs(repoCwd, gitBin);
  const prevOid = await readOptionalRefOid(repoCwd, refName, gitBin);
  if (!overwrite && prevOid) {
    throw createSnapshotError('SNAPSHOT_REF_EXISTS', `Snapshot ref already exists: ${refName}`, { refName, existingOid: prevOid });
  }
  const prevLedgerRecord = overwrite ? (readSnapshotLedger(commonDir).records[refName] ?? null) : null;

  const headSha = await resolveOptionalHeadSha(repoCwd, gitBin);
  const noFilterEnv = await buildNoFilterEnv(repoCwd, {}, gitBin);
  const statusRes = await execGitHardened(repoCwd, ['status', '--porcelain=v1', '-z', '-uall'], {
    binary: true,
    env: noFilterEnv,
    gitBin,
  });
  const parsedStatus = parsePorcelainZ(statusRes.stdoutBuffer);
  enforceDirtyLimits(repoCwd, parsedStatus.dirtyFiles, options);

  const baseInfo = await negotiatePackBase(repoCwd, headSha, options);
  const { indexTreeSha, worktreeTreeSha } = await computeIsolatedTrees(repoCwd, gitDir, options.includeUntracked !== false, {
    gitBin,
    noFilterEnv,
  });
  const synthEnv = {
    ...noFilterEnv,
    ...syntheticCommitEnv(path.join(gitDir, 'index'), domain === 'subagent-seed' ? 'Wisle Subagent Seed' : 'Wisle Handoff'),
  };

  const indexArgs = headSha
    ? ['commit-tree', indexTreeSha, '-p', headSha, '-m', `wisle-${domain}:index ${snapshotId}`]
    : ['commit-tree', indexTreeSha, '-m', `wisle-${domain}:index ${snapshotId}`];
  const indexCommitSha = (await execGitHardened(repoCwd, indexArgs, { env: synthEnv, gitBin })).stdout.trim();

  const snapArgs = headSha
    ? ['commit-tree', worktreeTreeSha, '-p', headSha, '-p', indexCommitSha, '-m', `wisle-${domain}:snapshot ${snapshotId}`]
    : ['commit-tree', worktreeTreeSha, '-p', indexCommitSha, '-m', `wisle-${domain}:snapshot ${snapshotId}`];
  const snapshotCommitSha = (await execGitHardened(repoCwd, snapArgs, { env: synthEnv, gitBin })).stdout.trim();

  await writeSnapshotRefCas(repoCwd, refName, snapshotCommitSha, prevOid, overwrite, gitBin);
  try {
    updateSnapshotLedger(commonDir, refName, {
      refName, domain, snapshotId, ownerId, commitSha: snapshotCommitSha, baseSha: baseInfo.baseSha, headSha, status: 'pending-ref', createdAtMs: Date.now(),
    });
    const { packBuffer, bundleSha256 } = await buildPackStream(repoCwd, snapshotCommitSha, baseInfo.baseSha, options, noFilterEnv);
    updateSnapshotLedger(commonDir, refName, {
      refName, domain, snapshotId, ownerId, commitSha: snapshotCommitSha, baseSha: baseInfo.baseSha, headSha, bundleSha256: bundleSha256 || null, status: 'active', createdAtMs: Date.now(),
    });
    return {
      snapshotId,
      domain,
      ownerId,
      refName,
      headSha,
      baseSha: baseInfo.baseSha,
      baseNegotiation: baseInfo.mode,
      unpushedCommitCount: baseInfo.unpushedCommitCount,
      indexTreeSha,
      worktreeTreeSha,
      indexCommitSha,
      snapshotCommitSha,
      packBuffer,
      packBytes: packBuffer.length,
      bundleSha256,
      packOutPath: typeof options.packOutPath === 'string' && options.packOutPath.trim() ? options.packOutPath.trim() : null,
      fingerprint: { headSha, indexTreeSha, worktreeTreeSha, statusHash: parsedStatus.statusHash },
      stagedFiles: parsedStatus.stagedFiles,
      unstagedFiles: parsedStatus.unstagedFiles,
      untrackedFiles: parsedStatus.untrackedFiles,
    };
  } catch (err) {
    await rollbackSnapshotWrite(repoCwd, commonDir, refName, snapshotCommitSha, prevOid, prevLedgerRecord, gitBin);
    throw err;
  }
}

/**
 * Convenience helper for subagent dirty-tree seeding under `refs/wisle/subagent-seed/<seedId>`.
 * @param {{ repoPath: string, seedId: string, ownerId?: string, includeUntracked?: boolean, maxDirtyFiles?: number, maxDirtyBytes?: number, gitBin?: string }} options
 */
export async function createSubagentSeedCommit(options) {
  return captureSnapshotCore({
    ...options,
    snapshotId: options.seedId,
    domain: 'subagent-seed',
    emitPack: false,
  });
}

/**
 * Release a subagent seed ref under `refs/wisle/subagent-seed/<seedId>` with expected-OID CAS.
 * @param {{ repoPath: string, seedId: string, expectedOid?: string, gitBin?: string }} options
 */
export async function releaseSubagentSeedCommit(options) {
  return releaseSnapshotCore({
    repoPath: options.repoPath,
    snapshotId: options.seedId,
    domain: 'subagent-seed',
    expectedOid: options.expectedOid,
    gitBin: options.gitBin,
  });
}
