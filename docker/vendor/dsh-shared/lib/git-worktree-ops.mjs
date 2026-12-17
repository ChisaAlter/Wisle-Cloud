/**
 * Internal `inspect` and `merge` operation implementations for
 * `vendor/dsh-shared/lib/git-worktree.mjs` (encapsulated behind package exports).
 */
import {
  HEX_SHA_RE,
  canonicalDir,
  computeIsolatedIndexDiff,
  diffGitTrees,
  createWorktreeError,
  gitMainRepositoryRoot,
  gitRepositoryRoot,
  isDirectory,
  probeMergeTreeBound,
} from './git-worktree-helpers.mjs';

const MAX_PAIRWISE_REFS = 16;
const VALID_MERGE_STRATEGIES = Object.freeze(new Set(['merge', 'ff-only', 'no-ff', 'squash']));

/**
 * Create a synthetic dangling commit (without touching any ref or HEAD) so
 * `git merge-tree` previews uncommitted/untracked edits accurately.
 * @param {any} runGit
 * @param {string} repoDir
 * @param {string} treeOid
 * @param {string} parentOid
 */
async function createSyntheticCandidateCommit(runGit, repoDir, treeOid, parentOid) {
  const synthEnv = {
    GIT_AUTHOR_NAME: 'Wisle Worktree Inspect',
    GIT_AUTHOR_EMAIL: 'worktree-inspect@wisle.local',
    GIT_COMMITTER_NAME: 'Wisle Worktree Inspect',
    GIT_COMMITTER_EMAIL: 'worktree-inspect@wisle.local',
  };
  const res = await runGit(
    repoDir,
    ['commit-tree', treeOid, '-p', parentOid, '-m', 'dsh-worktree-candidate'],
    { env: synthEnv },
  );
  return res.stdout.trim();
}

/** @param {any} runGit @param {string} repoInput @param {string} inspectDir */
async function resolveInspectMainRoot(runGit, repoInput, inspectDir) {
  if (repoInput && (await isDirectory(repoInput))) {
    const fromRepo = await gitMainRepositoryRoot(runGit, repoInput);
    if (fromRepo) return fromRepo;
  }
  return (await gitMainRepositoryRoot(runGit, inspectDir))
    || await gitRepositoryRoot(runGit, inspectDir);
}

/** @param {any} runGit @param {string} inspectDir @param {string} rawBaseRef @param {string | null} targetOid @param {string} headOid */
async function resolveInspectBaseRef(runGit, inspectDir, rawBaseRef, targetOid, headOid) {
  if (rawBaseRef) {
    const check = await runGit(inspectDir, ['rev-parse', '--verify', `${rawBaseRef}^{commit}`], { allowFailure: true });
    if (check.ok && check.stdout) return check.stdout.trim();
  }
  if (targetOid) {
    const mb = await runGit(inspectDir, ['merge-base', targetOid, headOid], { allowFailure: true });
    if (mb.ok && mb.stdout) return mb.stdout.trim();
  }
  return headOid;
}

/** @param {any} runGit @param {string} inspectDir @param {string} wtInput @param {string} candidateOid @param {string[] | undefined} peerRefs */
async function collectInspectParticipants(runGit, inspectDir, wtInput, candidateOid, peerRefs) {
  /** @type {Array<{ label: string, ref: string }>} */
  const participants = [];
  const seen = new Set();
  if (wtInput) {
    const curBranch = await runGit(inspectDir, ['rev-parse', '--abbrev-ref', 'HEAD'], { allowFailure: true });
    const label = curBranch.ok && curBranch.stdout && curBranch.stdout !== 'HEAD' ? curBranch.stdout : candidateOid;
    seen.add(label);
    participants.push({ label, ref: candidateOid });
  }
  for (const peer of Array.isArray(peerRefs) ? peerRefs : []) {
    const trimmed = typeof peer === 'string' ? peer.trim() : '';
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    participants.push({ label: trimmed, ref: trimmed });
  }
  return participants;
}

/** @param {any} runGit @param {string} mainRoot @param {Array<{ label: string, ref: string }>} participants */
async function buildPairwiseConflictMatrix(runGit, mainRoot, participants) {
  const capped = participants.slice(0, MAX_PAIRWISE_REFS);
  /** @type {Array<{ leftRef: string, rightRef: string, leftOid: string | null, rightOid: string | null, status: string, clean: boolean, conflictFiles: string[], mergeTreeOid: string | null }>} */
  const matrix = [];
  for (let i = 0; i < capped.length; i += 1) {
    for (let j = i + 1; j < capped.length; j += 1) {
      const left = capped[i];
      const right = capped[j];
      const probe = await probeMergeTreeBound(runGit, mainRoot, left.ref, right.ref);
      matrix.push({
        leftRef: left.label,
        rightRef: right.label,
        leftOid: probe.leftOid,
        rightOid: probe.rightOid,
        status: probe.status,
        clean: probe.clean,
        conflictFiles: probe.conflictFiles,
        mergeTreeOid: probe.mergeTreeOid,
      });
    }
  }
  return matrix;
}

/** @param {any} runGit @param {string} mainRoot @param {string} inspectDir @param {unknown} rawTargetRef */
async function resolveInspectHeadAndTarget(runGit, mainRoot, inspectDir, rawTargetRef) {
  const headRes = await runGit(inspectDir, ['rev-parse', '--verify', 'HEAD'], { allowFailure: true });
  if (!headRes.ok || !HEX_SHA_RE.test(headRes.stdout)) {
    throw createWorktreeError('UNBORN_REPOSITORY', `Repository at "${inspectDir}" has no commits yet.`);
  }
  const headOid = headRes.stdout.trim();
  const headTreeOid = (await runGit(inspectDir, ['rev-parse', '--verify', `${headOid}^{tree}`])).stdout.trim();
  const targetRef = typeof rawTargetRef === 'string' && rawTargetRef.trim() ? rawTargetRef.trim() : 'HEAD';
  const targetRes = await runGit(mainRoot, ['rev-parse', '--verify', `${targetRef}^{commit}`], { allowFailure: true });
  const targetOid = targetRes.ok && HEX_SHA_RE.test(targetRes.stdout) ? targetRes.stdout.trim() : null;
  return { headOid, headTreeOid, targetRef, targetOid };
}

/** @param {any} runGit @param {any} context */
async function inspectSnapshot(runGit, context) {
  const { params, rawBaseRef, targetOid, headOid, headTreeOid, mainRoot, inspectDir, wtInput } = context;
  const frozen = params.frozenOid;
  const base = await resolveInspectBaseRef(runGit, inspectDir, rawBaseRef, targetOid, frozen || headOid);
  const live = !frozen || wtInput ? await computeIsolatedIndexDiff(runGit, inspectDir, base) : null;
  const hasUncommittedChanges = live !== null && live.treeOid !== headTreeOid;
  const candidateOid = frozen || (hasUncommittedChanges && live
    ? await createSyntheticCandidateCommit(runGit, inspectDir, live.treeOid, headOid)
    : headOid);
  const diffResult = frozen
    ? await diffGitTrees(runGit, mainRoot, base, (await runGit(mainRoot, ['rev-parse', '--verify', frozen + '^{tree}'])).stdout.trim())
    : live;
  if (!diffResult) throw createWorktreeError('WORKSPACE_MISSING', 'Missing review snapshot');
  const hasNewCommits = (frozen || headOid) !== base;
  const checkoutChanged = Boolean(frozen && live && (live.treeOid !== diffResult.treeOid || headOid !== (params.frozenHeadOid || frozen)));
  return { base, diffResult, candidateOid, hasUncommittedChanges, hasNewCommits, checkoutChanged, checkoutTreeOid: live?.treeOid ?? null };
}

/**
 * Execute `inspect` primitive.
 * @param {any} runGit
 * @param {{ repoPath?: string, worktreePath?: string, baseRef?: string, targetRef?: string, peerRefs?: string[], frozenOid?: string, frozenHeadOid?: string | null }} params
 */
export async function inspectWorktreeOp(runGit, params) {
  const wtInput = typeof params?.worktreePath === 'string' ? params.worktreePath.trim() : '';
  const repoInput = typeof params?.repoPath === 'string' ? params.repoPath.trim() : '';
  const inspectDir = wtInput || repoInput;
  if (!inspectDir || !(await isDirectory(inspectDir))) {
    throw createWorktreeError('WORKSPACE_MISSING', `Inspect target does not exist: "${inspectDir}"`);
  }
  const mainRoot = await resolveInspectMainRoot(runGit, repoInput, inspectDir);
  if (!mainRoot) {
    throw createWorktreeError('NOT_A_GIT_REPO', `Inspect target is not a Git repository: "${inspectDir}"`);
  }

  const { headOid, headTreeOid, targetRef, targetOid } = await resolveInspectHeadAndTarget(
    runGit,
    mainRoot,
    inspectDir,
    params?.targetRef,
  );
  const rawBaseRef = typeof params?.baseRef === 'string' ? params.baseRef.trim() : '';
  const { base, diffResult, candidateOid, hasUncommittedChanges, hasNewCommits, checkoutChanged, checkoutTreeOid } =
    await inspectSnapshot(runGit, { params, rawBaseRef, targetOid, headOid, headTreeOid, mainRoot, inspectDir, wtInput });

  const mergeProbe = targetOid
    ? await probeMergeTreeBound(runGit, mainRoot, targetOid, candidateOid)
    : { status: 'unavailable', clean: false, conflictFiles: /** @type {string[]} */ ([]), leftOid: null, rightOid: candidateOid, mergeTreeOid: null };

  const participants = await collectInspectParticipants(runGit, inspectDir, wtInput, candidateOid, params?.peerRefs);
  const pairwiseConflicts = participants.length >= 2
    ? await buildPairwiseConflictMatrix(runGit, mainRoot, participants)
    : [];

  return {
    ok: /** @type {const} */ (true),
    repoRoot: mainRoot,
    worktreePath: wtInput ? await canonicalDir(wtInput) : null,
    baseRef: base,
    ...(params.frozenOid ? { checkoutChanged, checkoutTreeOid } : {}),
    targetRef,
    headOid,
    targetOid,
    treeOid: diffResult.treeOid,
    candidateOid,
    hasUncommittedChanges,
    hasNewCommits,
    hasChanges: hasUncommittedChanges || hasNewCommits,
    files: diffResult.files,
    diff: diffResult.diff,
    truncated: diffResult.truncated,
    mergePreview: {
      sourceOid: candidateOid,
      sourceTreeOid: diffResult.treeOid,
      targetOid,
      status: mergeProbe.status,
      clean: mergeProbe.clean,
      conflictFiles: mergeProbe.conflictFiles,
      mergeTreeOid: mergeProbe.mergeTreeOid,
    },
    pairwiseConflicts,
  };
}

/** @param {any} runGit @param {string} mainRoot @param {string} targetRef */
async function isTargetCheckedOut(runGit, mainRoot, targetRef) {
  if (targetRef === 'HEAD') return true;
  const headSym = await runGit(mainRoot, ['symbolic-ref', '--quiet', 'HEAD'], { allowFailure: true });
  if (!headSym.ok) return false;
  const fullHead = headSym.stdout.trim();
  const shortHead = fullHead.startsWith('refs/heads/') ? fullHead.slice('refs/heads/'.length) : fullHead;
  return targetRef === fullHead || targetRef === shortHead;
}

/** @param {any} runGit @param {string} mainRoot @param {string} targetRef */
async function resolveLocalBranchFullRef(runGit, mainRoot, targetRef) {
  const candidate = targetRef.startsWith('refs/heads/') ? targetRef : `refs/heads/${targetRef}`;
  const check = await runGit(mainRoot, ['show-ref', '--verify', '--quiet', candidate], { allowFailure: true });
  return check.ok ? candidate : null;
}

/** @param {any} runGit @param {string} mainRoot @param {any} ctx */
async function mergeNonCheckedOutTarget(runGit, mainRoot, ctx) {
  if (ctx.strategy !== 'ff-only') {
    return {
      ok: false,
      code: 'target_ref_not_checked_out',
      reason: `Target ref "${ctx.targetRef}" is not checked out in "${mainRoot}" (only strategy="ff-only" can CAS-update a non-checked-out branch).`,
    };
  }
  const fullRef = await resolveLocalBranchFullRef(runGit, mainRoot, ctx.targetRef);
  if (!fullRef) {
    return { ok: false, code: 'target_ref_not_found', reason: `Local branch "${ctx.targetRef}" not found.` };
  }
  const canFf = await runGit(mainRoot, ['merge-base', '--is-ancestor', ctx.targetOid, ctx.sourceOid], { allowFailure: true });
  if (!canFf.ok) {
    return { ok: false, code: 'not_fast_forward', reason: `Cannot fast-forward "${ctx.targetRef}" to "${ctx.sourceRef}".` };
  }
  const cas = await runGit(mainRoot, ['update-ref', fullRef, ctx.sourceOid, ctx.targetOid], { allowFailure: true });
  if (!cas.ok) {
    return { ok: false, code: 'target_ref_drifted', reason: `CAS update-ref failed for "${fullRef}": ${cas.stderr}` };
  }
  return {
    ok: true,
    merged: true,
    alreadyMerged: false,
    sourceRef: ctx.sourceRef,
    targetRef: ctx.targetRef,
    sourceOid: ctx.sourceOid,
    sourceTreeOid: ctx.sourceTreeOid,
    previousTargetOid: ctx.targetOid,
    commitOid: ctx.sourceOid,
    treeOid: ctx.sourceTreeOid,
    strategy: ctx.strategy,
  };
}

/** @param {string} strategy @param {string} sourceOid */
function buildCheckedOutMergeArgs(strategy, sourceOid) {
  if (strategy === 'ff-only') return ['merge', '--ff-only', '--', sourceOid];
  if (strategy === 'no-ff') return ['merge', '--no-ff', '--no-edit', '--', sourceOid];
  if (strategy === 'squash') return ['merge', '--squash', '--', sourceOid];
  return ['merge', '--no-edit', '--', sourceOid];
}

/** @param {any} runGit @param {string} mainRoot @param {any} ctx */
async function executeCheckedOutMerge(runGit, mainRoot, ctx) {
  const mergeRes = await runGit(mainRoot, buildCheckedOutMergeArgs(ctx.strategy, ctx.sourceOid), { allowFailure: true });
  if (!mergeRes.ok) {
    const unmerged = await runGit(mainRoot, ['diff', '--name-only', '--diff-filter=U'], { allowFailure: true });
    const conflictFiles = unmerged.ok
      ? unmerged.stdout.split(/\r?\n/).map((/** @type {string} */ line) => line.trim()).filter(Boolean)
      : [];
    const abortCmd = ctx.strategy === 'squash' ? ['reset', '--merge'] : ['merge', '--abort'];
    await runGit(mainRoot, abortCmd, { allowFailure: true });
    const isFfFail = ctx.strategy === 'ff-only' && conflictFiles.length === 0;
    return {
      ok: false,
      code: isFfFail ? 'not_fast_forward' : 'merge_conflict',
      conflict: !isFfFail,
      aborted: true,
      conflictFiles,
      reason: mergeRes.stderr || mergeRes.stdout || 'Git merge failed and was aborted cleanly.',
    };
  }

  if (ctx.strategy === 'squash') {
    const commitRes = await runGit(mainRoot, ['commit', '--no-edit', '-m', `Squash merge ${ctx.sourceRef}`], { allowFailure: true });
    if (!commitRes.ok) {
      await runGit(mainRoot, ['reset', '--merge'], { allowFailure: true });
      return {
        ok: false,
        code: 'squash_commit_failed',
        conflict: false,
        aborted: true,
        conflictFiles: /** @type {string[]} */ ([]),
        reason: commitRes.stderr || commitRes.stdout || 'Squash commit failed.',
      };
    }
  }

  const newHead = (await runGit(mainRoot, ['rev-parse', 'HEAD'])).stdout.trim();
  const newTree = (await runGit(mainRoot, ['rev-parse', 'HEAD^{tree}'])).stdout.trim();
  return {
    ok: true,
    merged: true,
    alreadyMerged: false,
    sourceRef: ctx.sourceRef,
    targetRef: ctx.targetRef,
    sourceOid: ctx.sourceOid,
    sourceTreeOid: ctx.sourceTreeOid,
    previousTargetOid: ctx.targetOid,
    commitOid: newHead,
    treeOid: newTree,
    strategy: ctx.strategy,
  };
}

/** @param {any} runGit @param {string} mainRoot @param {any} params @param {string} sourceRef @param {string} targetRef */
async function validateMergePreconditions(runGit, mainRoot, params, sourceRef, targetRef) {
  const [srcRes, dstRes] = await Promise.all([
    runGit(mainRoot, ['rev-parse', '--verify', `${sourceRef}^{commit}`], { allowFailure: true }),
    runGit(mainRoot, ['rev-parse', '--verify', `${targetRef}^{commit}`], { allowFailure: true }),
  ]);
  if (!srcRes.ok || !HEX_SHA_RE.test(srcRes.stdout)) {
    return { ok: false, code: 'source_ref_not_found', reason: `Cannot resolve sourceRef "${sourceRef}".` };
  }
  if (!dstRes.ok || !HEX_SHA_RE.test(dstRes.stdout)) {
    return { ok: false, code: 'target_ref_not_found', reason: `Cannot resolve targetRef "${targetRef}".` };
  }
  const sourceOid = srcRes.stdout.trim();
  const targetOid = dstRes.stdout.trim();

  if (params.expectedTargetOid && targetOid !== params.expectedTargetOid.trim()) {
    return {
      ok: false,
      code: 'target_ref_drifted',
      reason: `Target ref "${targetRef}" drifted from ${params.expectedTargetOid} to ${targetOid}.`,
      expectedTargetOid: params.expectedTargetOid.trim(),
      actualTargetOid: targetOid,
    };
  }

  const sourceTreeOid = (await runGit(mainRoot, ['rev-parse', '--verify', `${sourceOid}^{tree}`])).stdout.trim();
  if (params.expectedSourceTreeOid && sourceTreeOid !== params.expectedSourceTreeOid.trim()) {
    return {
      ok: false,
      code: 'source_tree_mismatch',
      reason: `Source tree OID ${sourceTreeOid} does not match expected ${params.expectedSourceTreeOid}.`,
      expectedSourceTreeOid: params.expectedSourceTreeOid.trim(),
      actualSourceTreeOid: sourceTreeOid,
    };
  }

  const statusRes = await runGit(mainRoot, ['status', '--porcelain', '-uall'], { allowFailure: true });
  if (!statusRes.ok || statusRes.stdout.length > 0) {
    return { ok: false, code: 'dirty_target_worktree', reason: 'Target repository working tree or index has uncommitted changes.' };
  }
  return { ok: true, sourceOid, targetOid, sourceTreeOid };
}

/**
 * Execute `merge` primitive.
 * @param {any} runGit
 * @param {{ repoPath: string, sourceRef: string, targetRef?: string, expectedSourceTreeOid?: string, expectedTargetOid?: string, strategy?: 'merge' | 'ff-only' | 'no-ff' | 'squash' }} params
 */
export async function mergeWorktreeOp(runGit, params) {
  const repoPath = typeof params?.repoPath === 'string' ? params.repoPath.trim() : '';
  const sourceRef = typeof params?.sourceRef === 'string' ? params.sourceRef.trim() : '';
  const targetRef = typeof params?.targetRef === 'string' && params.targetRef.trim() ? params.targetRef.trim() : 'HEAD';
  const strategy = params?.strategy || 'merge';
  if (!repoPath || !sourceRef) {
    return { ok: false, code: 'invalid_argument', reason: 'merge requires repoPath and sourceRef.' };
  }
  if (!VALID_MERGE_STRATEGIES.has(strategy)) {
    return { ok: false, code: 'invalid_strategy', reason: `Unsupported merge strategy: ${strategy}` };
  }
  const mainRoot = await gitMainRepositoryRoot(runGit, repoPath);
  if (!mainRoot) {
    return { ok: false, code: 'not_a_git_repository', reason: `Path is not a Git repository: ${repoPath}` };
  }

  const pre = await validateMergePreconditions(runGit, mainRoot, params, sourceRef, targetRef);
  if (!pre.ok) return pre;

  const already = await runGit(mainRoot, ['merge-base', '--is-ancestor', pre.sourceOid, pre.targetOid], { allowFailure: true });
  if (already.ok) {
    return {
      ok: true,
      merged: true,
      alreadyMerged: true,
      sourceRef,
      targetRef,
      sourceOid: pre.sourceOid,
      sourceTreeOid: pre.sourceTreeOid,
      previousTargetOid: pre.targetOid,
      commitOid: pre.targetOid,
      strategy,
    };
  }

  const ctx = {
    sourceRef,
    targetRef,
    sourceOid: pre.sourceOid,
    sourceTreeOid: pre.sourceTreeOid,
    targetOid: pre.targetOid,
    strategy,
  };
  return (await isTargetCheckedOut(runGit, mainRoot, targetRef))
    ? executeCheckedOutMerge(runGit, mainRoot, ctx)
    : mergeNonCheckedOutTarget(runGit, mainRoot, ctx);
}
