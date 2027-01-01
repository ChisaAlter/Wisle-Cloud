/**
 * Git worktree isolation, per-bot worker concurrency guard, verification command
 * runner, and DB-persisted worktree teardown for coding workers dispatched by Bots.
 *
 * All worktree ownership and retryable cleanup-pending state is persisted in SQLite
 * (`bot_worktrees` via `workStore`), with zero in-memory worktree maps.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { GIT_HARDENED_ARGS, createGitWorktreeManager, sanitizeGitEnv } from 'dsh-shared/git-worktree';
import { verificationDecision, verificationEvidence } from './verification.js';
import { parseAndValidateVerifyCommand, runVerifyCommand } from 'dsh-shared/verify-command';
import { validateWorkspaceBoundary } from 'dsh-shared/workspace-access';
import { BOT_WORKER_MAX_CONCURRENCY } from '../../src/shared/bot-types.js';
import { appendDecisionTsv, resolveWorktreePath, writeAtomicFile } from './fs-home.js';
import { authorizeManagedRemovalTarget, isSymlinkPath, managedWorktreeRoots, resolveCanonicalPath } from './worktree-boundary.js';
import { DEFAULT_SETTLED_WORKTREE_MS, sweepSettledWorktrees } from './worktree-sweep.js';

const execFileAsync = promisify(execFile);
const GIT_TIMEOUT_MS = 20_000;
const MAX_REPORTED_DIRTY_FILES = 30;

export {
  BOT_WORKER_MAX_CONCURRENCY,
  DEFAULT_SETTLED_WORKTREE_MS,
  parseAndValidateVerifyCommand,
  runVerifyCommand,
  sweepSettledWorktrees,
};

/** @param {string} root @param {string} target */
function isWithinBoundary(root, target) {
  const normRoot = process.platform === 'win32' ? root.toLowerCase() : root;
  const normTarget = process.platform === 'win32' ? target.toLowerCase() : target;
  if (normTarget === normRoot) return true;
  const prefix = normRoot.endsWith(path.sep) ? normRoot : `${normRoot}${path.sep}`;
  return normTarget.startsWith(prefix);
}

/**
 * Validate that a worker `cwd` is an existing directory outside sensitive system,
 * `$HOME`, `$DSH_HOME`, and `_meta` boundaries.
 * @param {string} cwd
 * @param {{ metaRoot?: string, dshHome?: string }} [options]
 */
export function validateWorkerCwd(cwd, { metaRoot = '', dshHome = '' } = {}) {
  const raw = String(cwd ?? '').trim();
  if (!raw) throw Object.assign(new Error('Worker cwd is required.'), { code: 'unsafe_worker_cwd' });
  const extraForbiddenRoots = metaRoot ? [metaRoot] : [];
  const check = validateWorkspaceBoundary(raw, { dshHome, extraForbiddenRoots });
  if (!check.ok) {
    throw Object.assign(new Error(check.reason || `Unsafe worker cwd: ${raw}`), { code: 'unsafe_worker_cwd', detailCode: check.code });
  }
  const realCwd = check.canonicalPath;
  const tmpDir = resolveCanonicalPath(os.tmpdir());
  if (realCwd.toLowerCase() === tmpDir.toLowerCase()) {
    throw Object.assign(new Error(`Refusing broad base directory as worker cwd: ${realCwd}`), { code: 'unsafe_worker_cwd' });
  }
  if (metaRoot && isWithinBoundary(resolveCanonicalPath(metaRoot), realCwd)) {
    throw Object.assign(new Error(`Refusing bots internal metadata directory as worker cwd: ${realCwd}`), { code: 'unsafe_worker_cwd' });
  }
  return realCwd;
}

/** @param {string[]} args @param {{ cwd: string, timeoutMs?: number }} opts */
async function defaultExecGit(args, { cwd, timeoutMs = GIT_TIMEOUT_MS }) {
  const { stdout, stderr } = await execFileAsync(
    'git',
    [...GIT_HARDENED_ARGS, '-c', 'protocol.ext.allow=never', ...args],
    {
      cwd,
      env: sanitizeGitEnv(),
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 2 * 1024 * 1024,
    },
  );
  return { stdout: String(stdout ?? ''), stderr: String(stderr ?? '') };
}

/**
 * Detect whether `cwd` resides inside a Git repository and resolve its root & HEAD.
 * @param {string} cwd
 * @param {{ execGit?: typeof defaultExecGit }} [options]
 */
export async function detectGitRepository(cwd, options = {}) {
  const resolved = path.resolve(String(cwd ?? ''));
  if (!resolved || !fs.existsSync(resolved)) {
    return { isGitRepo: false, repoRoot: null, branch: null, headSha: null };
  }
  const execGit = typeof options.execGit === 'function' ? options.execGit : defaultExecGit;
  try {
    const top = await execGit(['rev-parse', '--show-toplevel'], { cwd: resolved });
    const repoRoot = top.stdout.trim();
    if (!repoRoot) return { isGitRepo: false, repoRoot: null, branch: null, headSha: null };
    let headSha = null;
    let branch = null;
    try {
      const sha = await execGit(['rev-parse', 'HEAD'], { cwd: repoRoot });
      headSha = sha.stdout.trim() || null;
    } catch {
      headSha = null;
    }
    try {
      const br = await execGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: repoRoot });
      branch = br.stdout.trim() || null;
    } catch {
      branch = null;
    }
    return { isGitRepo: true, repoRoot: path.resolve(repoRoot), branch, headSha };
  } catch {
    return { isGitRepo: false, repoRoot: null, branch: null, headSha: null };
  }
}

/**
 * Check whether `botId` is within its concurrent active worker limit.
 * @param {any} workStore
 * @param {string} botId
 * @param {{ maxConcurrency?: number }} [options]
 */
export function checkWorkerConcurrency(workStore, botId, options = {}) {
  const maxConcurrency = Math.max(1, Number(options.maxConcurrency) || BOT_WORKER_MAX_CONCURRENCY);
  const openRows = workStore?.listWork?.({ botId, openOnly: true, limit: 100 }) ?? [];
  const activeDispatches = openRows.map((/** @type {any} */ row) => row.dispatchId);
  return {
    allowed: openRows.length < maxConcurrency,
    activeCount: openRows.length,
    maxConcurrency,
    activeDispatches,
  };
}

/**
 * Create an isolated Git worktree under `<metaRoot>/worktrees/<dispatchId>`.
 * @param {{
 *   repoRoot: string,
 *   metaRoot: string,
 *   dispatchId: string,
 *   baseRef?: string,
 *   branchName?: string,
 *   execGit?: typeof defaultExecGit,
 * }} params
 */
export async function createIsolatedWorktree(params) {
  const { repoRoot, metaRoot, dispatchId, baseRef = 'HEAD' } = params;
  const worktreePath = resolveWorktreePath(metaRoot, dispatchId);
  if (typeof params.execGit === 'function') {
    fs.mkdirSync(path.dirname(worktreePath), { recursive: true });
    await params.execGit(['worktree', 'add', '--detach', worktreePath, baseRef], { cwd: repoRoot });
    return { worktreePath, repoRoot, dispatchId, baseRef, branchName: null, created: true };
  }
  const manager = createGitWorktreeManager();
  const res = await manager.prepare({
    repoPath: repoRoot,
    worktreePath,
    branchName: params.branchName,
    dispatchId,
    baseRef,
    useWorktree: true,
  });
  return {
    worktreePath: res.worktreePath,
    repoRoot: res.repoRoot,
    dispatchId,
    baseRef: res.baseCommit || baseRef,
    branchName: res.branchName,
    created: !res.reused,
  };
}

/**
 * Safely remove an isolated worktree inside managed worktree roots.
 * Rejects symlinks, main repository paths, and unmanaged directories.
 * @param {{
 *   repoRoot?: string | null,
 *   metaRoot: string,
 *   dispatchId: string,
 *   worktreePath?: string | null,
 *   branchName?: string | null,
 *   managedRoots?: string[],
 *   execGit?: typeof defaultExecGit,
 * }} params
 */
export async function removeIsolatedWorktree(params) {
  const { repoRoot = null, metaRoot, dispatchId, branchName = null } = params;
  const expectedPath = resolveWorktreePath(metaRoot, dispatchId);
  const targetPath = params.worktreePath ? path.resolve(params.worktreePath) : expectedPath;
  const managedRoots = Array.isArray(params.managedRoots) && params.managedRoots.length > 0
    ? params.managedRoots
    : managedWorktreeRoots(metaRoot);

  if (typeof params.execGit !== 'function') {
    const manager = createGitWorktreeManager();
    const res = await manager.reclaim({
      repoPath: repoRoot || undefined,
      worktreePath: targetPath,
      branchName: branchName || undefined,
      managedRoots,
      force: true,
    });
    if (!res.ok) {
      return {
        ok: false,
        removed: false,
        retryable: res.retryable !== false,
        ...(res.code ? { code: res.code } : {}),
        error: res.error || 'worktree_reclaim_failed',
        worktreePath: targetPath,
        branchName,
      };
    }
    return {
      ok: true,
      removed: !fs.existsSync(targetPath),
      branchDeleted: Boolean(res.branchDeleted),
      worktreePath: targetPath,
      branchName,
    };
  }

  const auth = authorizeManagedRemovalTarget(targetPath, repoRoot, managedRoots);
  if (!auth.allowed) {
    return { ok: false, removed: false, retryable: false, code: 'WORKTREE_NOT_MANAGED', error: auth.error, worktreePath: targetPath, branchName };
  }

  const execGit = params.execGit;
  let gitRemoved = false;
  if (repoRoot && fs.existsSync(repoRoot)) {
    try {
      await execGit(['worktree', 'remove', '--force', targetPath], { cwd: repoRoot });
      gitRemoved = true;
    } catch {
      // Fall back to direct boundary-checked removal below.
    }
    try {
      await execGit(['worktree', 'prune'], { cwd: repoRoot });
    } catch {
      // Best-effort prune.
    }
  }
  if (fs.existsSync(targetPath)) {
    if (isSymlinkPath(targetPath)) {
      return { ok: false, removed: false, retryable: false, code: 'WORKTREE_NOT_MANAGED', error: `Refusing to reclaim symbolic link target: "${targetPath}".`, worktreePath: targetPath, branchName };
    }
    await fs.promises.rm(targetPath, { recursive: true, force: true });
  }
  return { ok: !fs.existsSync(targetPath), removed: !fs.existsSync(targetPath), gitRemoved, worktreePath: targetPath, branchName };
}

/** @param {any} args @param {string} effectiveCwd */
export function formatWorkerPrompt(args, effectiveCwd) {
  const sections = [String(args.prompt ?? '').trim()];
  if (args.doneMeans) sections.push(`## Done Means\n${String(args.doneMeans).trim()}`);
  if (args.verifyCmd) sections.push(`## Verification Command\n\`${String(args.verifyCmd).trim()}\``);
  sections.push(`## Working Directory\n\`${effectiveCwd}\``);
  return sections.join('\n\n');
}

/** @param {{ commitCount: number, hasNewCommits: boolean, dirtyFiles: string[], branch: string | null }} info */
function formatWorktreeChangeSummary({ commitCount, hasNewCommits, dirtyFiles, branch }) {
  const parts = [];
  if (branch) parts.push(`branch=${branch}`);
  if (hasNewCommits) parts.push(commitCount > 0 ? `${commitCount} 个新提交` : 'HEAD 已偏离基准提交');
  if (dirtyFiles.length > 0) {
    const preview = dirtyFiles.slice(0, 8).join(', ');
    const more = dirtyFiles.length > 8 ? ` (+${dirtyFiles.length - 8} more)` : '';
    parts.push(`${dirtyFiles.length} 个未提交文件：${preview}${more}`);
  }
  return parts.length > 0 ? parts.join('; ') : 'clean (no commits or file edits)';
}

/** @param {{ worktreePath: string, baseSha: string | null, exists: boolean, summary: string, inspectionError: string | null }} base */
function emptyWorktreeInspection({ worktreePath, baseSha, exists, summary, inspectionError }) {
  return {
    exists, worktreePath, baseSha, headSha: null, branch: null, treeOid: null, candidateOid: null, commitCount: 0,
    dirtyFiles: [], hasUncommittedChanges: false, hasNewCommits: false, hasChanges: false, summary, inspectionError,
  };
}

/** @param {typeof defaultExecGit} execGit @param {string} worktreePath @param {string | null} baseSha */
async function readWorktreeHeadState(execGit, worktreePath, baseSha) {
  const headRes = await execGit(['rev-parse', 'HEAD'], { cwd: worktreePath });
  const headSha = headRes.stdout.trim() || null;
  let branch = null;
  try {
    const rawBr = (await execGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: worktreePath })).stdout.trim();
    branch = rawBr && rawBr !== 'HEAD' ? rawBr : null;
  } catch {
    branch = null;
  }
  const hasNewCommits = Boolean(baseSha && headSha && headSha !== baseSha);
  let commitCount = 0;
  if (hasNewCommits && baseSha && headSha) {
    try {
      const parsed = Number.parseInt((await execGit(['rev-list', '--count', `${baseSha}..${headSha}`], { cwd: worktreePath })).stdout.trim(), 10);
      commitCount = Number.isFinite(parsed) && parsed >= 0 ? parsed : 1;
    } catch {
      commitCount = 1;
    }
  }
  return { headSha, branch, hasNewCommits, commitCount };
}

/** @param {{ worktreePath: string, repoRoot?: string | null, baseSha?: string | null, execGit?: typeof defaultExecGit }} params */
export async function inspectWorktreeDirectory(params) {
  const worktreePath = path.resolve(String(params.worktreePath ?? ''));
  const baseSha = params.baseSha ? String(params.baseSha).trim() : null;
  const execGit = typeof params.execGit === 'function' ? params.execGit : defaultExecGit;
  if (!worktreePath || !fs.existsSync(worktreePath)) {
    return emptyWorktreeInspection({ worktreePath, baseSha, exists: false, summary: '未找到工作树目录', inspectionError: null });
  }
  try {
    const statusOut = await execGit(['status', '--porcelain'], { cwd: worktreePath });
    const dirtyFiles = statusOut.stdout.split(/\r?\n/u).map((line) => line.trimEnd()).filter(Boolean);
    const { headSha, branch, hasNewCommits, commitCount } = await readWorktreeHeadState(execGit, worktreePath, baseSha);
    let treeOid = null;
    let candidateOid = headSha;
    if (typeof params.execGit !== 'function') {
      try {
        const inspected = await createGitWorktreeManager().inspect({
          repoPath: params.repoRoot || undefined,
          worktreePath,
          baseRef: baseSha || undefined,
        });
        treeOid = inspected.treeOid ?? null;
        candidateOid = inspected.candidateOid ?? headSha;
      } catch {
        // Preserve basic git inspection result if isolated-index inspect fails.
      }
    }
    const hasUncommittedChanges = dirtyFiles.length > 0;
    const hasChanges = hasUncommittedChanges || hasNewCommits;
    return {
      exists: true, worktreePath, baseSha, headSha, branch, treeOid, candidateOid, commitCount,
      dirtyFiles: dirtyFiles.slice(0, MAX_REPORTED_DIRTY_FILES),
      hasUncommittedChanges, hasNewCommits, hasChanges,
      summary: formatWorktreeChangeSummary({ commitCount, hasNewCommits, dirtyFiles, branch }),
      inspectionError: null,
    };
  } catch (error) {
    const msg = String(/** @type {any} */ (error)?.message ?? error);
    return emptyWorktreeInspection({ worktreePath, baseSha, exists: true, summary: `Git 状态检查失败，请稍后重试。`, inspectionError: msg });
  }
}

/** @param {any} worktree */
export function formatRetainedWorktreeNote(worktree) {
  if (!worktree?.retained || !worktree.worktreePath) return '';
  return `\n已保留隔离工作树：\`${worktree.worktreePath}\`${worktree.summary ? `（${worktree.summary}）` : ''}`;
}

/** @param {{ passed: boolean, verify: any, verifyCmd: string, verifyStatus?: string, turn: any, dispatchId: string, worktree: any }} info */
export function formatWorkerOutcomeComment({ passed, verify, verifyCmd, verifyStatus, turn, dispatchId, worktree }) {
  const worktreeNote = formatRetainedWorktreeNote(worktree);
  if (verifyStatus === 'unsupported') return `当前环境不支持验证：${verifyCmd}${worktreeNote}`;
  if (verifyStatus === 'not_run') return `验证未执行或缺少执行记录：${verifyCmd}。${turn?.error || ''}${worktreeNote}`;
  if (!passed) {
    const base = verify
      ? `任务验证失败（退出码 ${verify.exitCode}，命令：\`${verifyCmd}\`）：\n${verify.tail || '(无输出)'}`
      : '任务执行失败，请重试。';
    return `${base}${worktreeNote}`;
  }
  const base = verify
    ? `任务验证通过（退出码 0，命令：\`${verifyCmd}\`）。`
    : `任务已完成（执行编号：${dispatchId}）。`;
  return `${base}${worktreeNote}`;
}

/** @param {any} params */
function recordWorkerItemOutcome(params) {
  const { runtime, caller, homeDir, itemUid, dispatchId, verifyCmd, verify, turn, passed, doneMeans, worktree } = params;
  if (!itemUid) return null;
  const cmd = parseAndValidateVerifyCommand(verifyCmd);
  const proof = verificationEvidence({ verifyCmd, verifyArgv: cmd.ok ? cmd.argv : null }, verify);
  const notesParts = [doneMeans ? String(doneMeans).slice(0, 220) : ''];
  if (worktree?.retained && worktree.worktreePath) notesParts.push(`worktree=${worktree.worktreePath}`);
  const entry = appendDecisionTsv(homeDir, itemUid, {
    actor: `worker:${dispatchId}`, ...verificationDecision(proof, passed, dispatchId),
    notes: notesParts.filter(Boolean).join(' | ').slice(0, 300),
  }, { botId: caller.bot.id }).entry;

  const comment = formatWorkerOutcomeComment({ passed, verify, verifyCmd, turn, dispatchId, worktree });
  if (typeof runtime.itemsStore?.recordWorkerReceipt === 'function') {
    runtime.itemsStore.recordWorkerReceipt(itemUid, {
      dispatchId,
      status: passed ? undefined : 'needs_you',
      text: comment,
    });
  } else {
    const actor = { kind: 'orca', why: 'worker_settled' };
    if (!passed) runtime.itemsStore.set(itemUid, { status: 'needs_you', comment }, actor);
    else runtime.itemsStore.comment(itemUid, { text: comment, dispatchId }, actor);
  }
  return entry;
}

/** @param {unknown} keepWorktree @param {any} inspection */
function decideWorktreeRetention(keepWorktree, inspection) {
  if (keepWorktree === true) return { retain: true, reason: 'explicit_keep' };
  if (keepWorktree === false) return { retain: false, reason: 'explicit_discard' };
  if (inspection.hasChanges) return { retain: true, reason: 'unmerged_changes' };
  if (inspection.inspectionError && inspection.exists) return { retain: true, reason: 'inspection_failed_safe_keep' };
  return { retain: false, reason: 'clean_worktree' };
}

/** @param {boolean} retain @param {any} worktreeRunner @param {string} dispatchId @param {any} onError */
async function disposeOrRetainWorktree(retain, worktreeRunner, dispatchId, onError) {
  if (retain) {
    worktreeRunner.markWorktreeRetained?.(dispatchId);
    return { cleaned: false, cleanupPending: false, cleanupError: null };
  }
  try {
    const cleanRes = await worktreeRunner.cleanupWorktree(dispatchId);
    const cleaned = Boolean(cleanRes?.removed);
    return { cleaned, cleanupPending: !cleaned && Boolean(cleanRes?.retryable), cleanupError: cleaned ? null : (cleanRes?.error ?? null) };
  } catch (cleanupErr) {
    const cleanupError = String(/** @type {any} */ (cleanupErr)?.message ?? cleanupErr);
    onError?.('bot_work_start:cleanup', cleanupErr, { dispatchId });
    return { cleaned: false, cleanupPending: true, cleanupError };
  }
}

/**
 * Decide whether to keep or reclaim an isolated worktree after worker completion.
 * Persists retryable `cleanup_pending` state when cleanup fails.
 * @param {{
 *   isolatedWorktree: boolean,
 *   keepWorktree: unknown,
 *   worktreeRunner: any,
 *   dispatchId: string,
 *   effectiveCwd: string,
 *   onError?: (tag: string, err: unknown, meta?: Record<string, any>) => void,
 * }} params
 */
export async function settleWorkerWorktree({ isolatedWorktree, keepWorktree, worktreeRunner, dispatchId, effectiveCwd, onError }) {
  if (!isolatedWorktree) {
    return { isolated: false, retained: false, cleaned: false, reason: 'direct_cwd', worktreePath: effectiveCwd };
  }
  const inspection = typeof worktreeRunner.inspectWorktreeChanges === 'function'
    ? await worktreeRunner.inspectWorktreeChanges(dispatchId)
    : await inspectWorktreeDirectory({ worktreePath: effectiveCwd });

  const { retain, reason } = decideWorktreeRetention(keepWorktree, inspection);
  const disposal = await disposeOrRetainWorktree(retain, worktreeRunner, dispatchId, onError);

  return {
    isolated: true, retained: retain || !disposal.cleaned, ...disposal, reason,
    worktreePath: inspection.worktreePath || effectiveCwd,
    branch: inspection.branch, baseSha: inspection.baseSha, headSha: inspection.headSha,
    treeOid: inspection.treeOid ?? null, candidateOid: inspection.candidateOid ?? null,
    commitCount: inspection.commitCount, dirtyFiles: inspection.dirtyFiles,
    hasUncommittedChanges: inspection.hasUncommittedChanges, hasNewCommits: inspection.hasNewCommits,
    hasChanges: inspection.hasChanges, summary: inspection.summary,
  };
}

/** @param {any} params */
export async function executeDispatchedWorker(params) {
  const { runtime, caller, homeDir, worktreeRunner, dispatchId, sessionId, effectiveCwd, isolatedWorktree, itemUid, args, onError, runWorkerTurn } = params;
  const verifyCmd = args.verifyCmd ? String(args.verifyCmd).trim() : '';
  const workerPrompt = formatWorkerPrompt(args, effectiveCwd);
  /** @type {any} */ let worktree = null;
  let worktreeSettled = false;

  const settleOnce = async () => {
    if (worktreeSettled) return worktree;
    worktreeSettled = true;
    worktree = await settleWorkerWorktree({
      isolatedWorktree, keepWorktree: args.keepWorktree, worktreeRunner, dispatchId, effectiveCwd, onError,
    });
    return worktree;
  };

  try {
    const turn = typeof runWorkerTurn === 'function'
      ? await runWorkerTurn({ workerPrompt, effectiveCwd, dispatchId, sessionId })
      : await runtime.sessionRuntime.runSingleTurn(sessionId, workerPrompt, {
        botId: caller.bot.id, sourceKind: 'dsh-bots:worker', source: { kind: 'dsh-bots:worker', dispatchId },
      });
    const turnOk = turn?.ok !== false;
    const verify = turnOk && verifyCmd ? await worktreeRunner.verifyWorkerResult(verifyCmd, { cwd: effectiveCwd }) : null;
    const passed = turnOk && (!verify || verify.ok);
    const exitCode = verify ? verify.exitCode : (turnOk ? 0 : 1);
    const settledWorktree = await settleOnce();
    const decisionEntry = recordWorkerItemOutcome({
      runtime, caller, homeDir, itemUid, dispatchId, verifyCmd, verify, turn, passed, doneMeans: args.doneMeans, worktree: settledWorktree,
    });
    runtime.workStore.closeWorkByDispatch?.(dispatchId, { reason: passed ? 'task_gone' : 'start_failed' });
    return { ok: passed, exitCode, turn, verify, decisionEntry, worktree: settledWorktree, dispatchId, sessionId };
  } catch (error) {
    const msg = String(/** @type {any} */ (error)?.message ?? error);
    onError?.('bot_work_start', error, { dispatchId, sessionId, itemUid });
    const settledWorktree = await settleOnce();
    runtime.workStore.closeWorkByDispatch?.(dispatchId, { reason: 'start_failed' });
    return { ok: false, exitCode: 1, error: msg, worktree: settledWorktree, dispatchId, sessionId };
  } finally {
    if (!worktreeSettled && isolatedWorktree) {
      await settleOnce().catch((cleanupErr) => { onError?.('bot_work_start:cleanup', cleanupErr, { dispatchId }); });
    }
    runtime.eventBus.emit({ botIds: [caller.bot.id], kinds: ['workers', 'items', 'chats'] });
  }
}

/**
 * File-backed fallback persistence ONLY when `workStore` lacks SQLite `bot_worktrees` methods.
 * @param {string} metaRoot
 */
function createFallbackWorktreeRegistry(metaRoot) {
  const filePath = path.join(metaRoot, 'worktrees', '.worktree-registry.json');
  const readAll = () => {
    try {
      if (!fs.existsSync(filePath)) return {};
      const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  };
  const saveAll = (/** @type {Record<string, any>} */ map) => {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    writeAtomicFile(filePath, `${JSON.stringify(map, null, 2)}\n`);
  };
  return {
    upsert: (/** @type {any} */ rec) => {
      const all = readAll();
      all[rec.dispatchId] = { ...rec, status: rec.status || 'active', updatedAt: Date.now() };
      saveAll(all);
      return all[rec.dispatchId];
    },
    get: (/** @type {string} */ dispatchId) => readAll()[dispatchId] ?? null,
    markRetained: (/** @type {string} */ dispatchId) => {
      const all = readAll();
      if (!all[dispatchId]) return null;
      all[dispatchId] = { ...all[dispatchId], status: 'retained', retained: true, updatedAt: Date.now() };
      saveAll(all);
      return all[dispatchId];
    },
    markCleanupPending: (/** @type {string} */ dispatchId, /** @type {string} */ error) => {
      const all = readAll();
      if (!all[dispatchId]) return null;
      all[dispatchId] = {
        ...all[dispatchId],
        status: 'cleanup_pending',
        cleanupError: error,
        cleanupAttempts: Number(all[dispatchId].cleanupAttempts ?? 0) + 1,
        updatedAt: Date.now(),
      };
      saveAll(all);
      return all[dispatchId];
    },
    markCleaned: (/** @type {string} */ dispatchId) => {
      const all = readAll();
      if (!all[dispatchId]) return null;
      all[dispatchId] = { ...all[dispatchId], status: 'cleaned', cleanupError: null, updatedAt: Date.now() };
      saveAll(all);
      return all[dispatchId];
    },
    list: (/** @type {{ status?: string | string[] }} */ opts = {}) => {
      const wanted = opts.status ? (Array.isArray(opts.status) ? new Set(opts.status) : new Set([opts.status])) : null;
      return Object.values(readAll()).filter((r) => !wanted || wanted.has(r.status));
    },
  };
}

/** @param {any} workStore @param {string} metaRoot */
function createWorktreePersistenceAdapter(workStore, metaRoot) {
  if (workStore && typeof workStore.upsertWorktreeRecord === 'function') {
    return {
      upsert: (/** @type {any} */ rec) => workStore.upsertWorktreeRecord(rec),
      get: (/** @type {string} */ dispatchId) => workStore.getWorktreeRecord(dispatchId),
      markRetained: (/** @type {string} */ dispatchId) => workStore.markWorktreeRetained(dispatchId),
      markCleanupPending: (/** @type {string} */ dispatchId, /** @type {string} */ error) => workStore.markWorktreeCleanupPending(dispatchId, error),
      markCleaned: (/** @type {string} */ dispatchId) => workStore.markWorktreeCleaned(dispatchId),
      list: (/** @type {{ status?: string | string[] }} */ opts = {}) => workStore.listWorktreeRecords(opts),
    };
  }
  return createFallbackWorktreeRegistry(metaRoot);
}

/**
 * Create a DB-backed worktree & verification runner bound to `_meta` and `workStore`.
 * Zero in-memory worktree maps: every created/retained/pending-cleanup record is persisted.
 * @param {{
 *   metaRoot: string,
 *   dshHome?: string,
 *   workStore?: any,
 *   maxConcurrency?: number,
 *   execGit?: typeof defaultExecGit,
 *   execCommand?: (cmd: string, opts: { cwd: string, timeoutMs: number }) => Promise<any>,
 *   gitManager?: ReturnType<typeof createGitWorktreeManager>,
 * }} deps
 */
export function createWorktreeRunner(deps) {
  const { metaRoot, dshHome = '', workStore = null, maxConcurrency = BOT_WORKER_MAX_CONCURRENCY, execGit, execCommand } = deps ?? {};
  if (!metaRoot) throw new Error('createWorktreeRunner requires metaRoot');
  const persistence = createWorktreePersistenceAdapter(workStore, metaRoot);
  const gitManager = deps?.gitManager ?? createGitWorktreeManager();
  const checkConcurrency = (/** @type {string} */ botId) => checkWorkerConcurrency(workStore, botId, { maxConcurrency });

  /**
   * Prepare worker working directory.
   * When `useWorktree !== false` (or `into === 'new-worktree'`), strictly requires a Git repo
   * with a committed HEAD and throws explicitly on non-Git or unborn repositories.
   * @param {{ botId: string, cwd: string, dispatchId: string, executionId?: string | null, useWorktree?: boolean, into?: string | null, baseRef?: string, branchName?: string, skipQuotaCheck?: boolean }} params
   */
  async function prepareWorkerCwd(params) {
    const { botId, cwd, dispatchId, executionId = null, useWorktree = true, into = null, baseRef, branchName, skipQuotaCheck = false } = params;
    if (!skipQuotaCheck) {
      const quota = checkConcurrency(botId);
      if (!quota.allowed) {
        throw Object.assign(
          new Error(`Worker concurrency limit reached (${quota.activeCount}/${quota.maxConcurrency}) for bot ${botId}`),
          { code: 'worker_concurrency_exceeded', data: quota },
        );
      }
    }
    const resolvedCwd = validateWorkerCwd(cwd, { metaRoot, dshHome });
    const wantsWorktree = into ? into === 'new-worktree' : useWorktree !== false;

    if (!wantsWorktree) {
      const direct = typeof execGit === 'function'
        ? await detectGitRepository(resolvedCwd, { execGit })
        : await gitManager.prepare({ repoPath: resolvedCwd, useWorktree: false });
      return {
        cwd: resolvedCwd,
        originalCwd: resolvedCwd,
        isolatedWorktree: false,
        isGitRepo: Boolean('isGitRepo' in direct ? direct.isGitRepo : direct.repoRoot),
        repoRoot: direct.repoRoot ?? null,
        worktreePath: null,
        branchName: null,
        baseSha: ('headSha' in direct ? direct.headSha : direct.baseCommit) ?? null,
        dirtyBaseline: 'dirtyBaseline' in direct ? direct.dirtyBaseline : null,
      };
    }

    if (typeof execGit === 'function') {
      const repo = await detectGitRepository(resolvedCwd, { execGit });
      if (!repo.isGitRepo || !repo.repoRoot) {
        throw Object.assign(new Error(`Cannot create isolated worktree: "${resolvedCwd}" is not a Git repository.`), { code: 'NOT_A_GIT_REPO' });
      }
      if (!repo.headSha) {
        throw Object.assign(new Error(`Cannot create isolated worktree: Git repository "${repo.repoRoot}" has no commits (unborn HEAD).`), { code: 'UNBORN_REPOSITORY' });
      }
      const created = await createIsolatedWorktree({
        repoRoot: repo.repoRoot, metaRoot, dispatchId, baseRef: baseRef || repo.headSha, execGit,
      });
      persistence.upsert({
        dispatchId, executionId, botId, repoRoot: repo.repoRoot,
        worktreePath: created.worktreePath, branchName: created.branchName, baseSha: repo.headSha, status: 'active',
      });
      return {
        cwd: created.worktreePath, originalCwd: resolvedCwd, isolatedWorktree: true,
        isGitRepo: true, repoRoot: repo.repoRoot, worktreePath: created.worktreePath,
        branchName: created.branchName, baseSha: repo.headSha, dirtyBaseline: null,
      };
    }

    const prepared = await gitManager.prepare({
      repoPath: resolvedCwd,
      worktreePath: resolveWorktreePath(metaRoot, dispatchId),
      branchName,
      dispatchId,
      baseRef,
      useWorktree: true,
    });
    persistence.upsert({
      dispatchId, executionId, botId, repoRoot: prepared.repoRoot,
      worktreePath: prepared.worktreePath, branchName: prepared.branchName, baseSha: prepared.baseCommit, status: 'active',
    });
    return {
      cwd: prepared.worktreePath, originalCwd: resolvedCwd, isolatedWorktree: true,
      isGitRepo: true, repoRoot: prepared.repoRoot, worktreePath: prepared.worktreePath,
      branchName: prepared.branchName, baseSha: prepared.baseCommit, dirtyBaseline: null,
    };
  }

  /** @param {string} dispatchId */
  function inspectWorktreeChanges(dispatchId) {
    const tracked = persistence.get(dispatchId);
    return inspectWorktreeDirectory({
      worktreePath: tracked?.worktreePath ?? resolveWorktreePath(metaRoot, dispatchId),
      repoRoot: tracked?.repoRoot ?? null,
      baseSha: tracked?.baseSha ?? null,
      execGit,
    });
  }

  /** @param {string} dispatchId */
  function markWorktreeRetained(dispatchId) {
    return persistence.markRetained(dispatchId);
  }

  /** @param {string} dispatchId */
  async function cleanupWorktree(dispatchId) {
    const tracked = persistence.get(dispatchId);
    if (!tracked) return { ok: true, removed: false, reason: 'not_tracked' };
    try {
      const managedRoots = managedWorktreeRoots(metaRoot, tracked.worktreePath);
      const res = typeof execGit === 'function'
        ? await removeIsolatedWorktree({
          repoRoot: tracked.repoRoot, metaRoot, dispatchId,
          worktreePath: tracked.worktreePath, branchName: tracked.branchName,
          managedRoots, execGit,
        })
        : await gitManager.reclaim({
          repoPath: tracked.repoRoot || undefined,
          worktreePath: tracked.worktreePath,
          branchName: tracked.branchName || undefined,
          managedRoots,
          force: true,
        });
      if (res.ok) {
        persistence.markCleaned(dispatchId);
        return { ok: true, removed: true, branchDeleted: Boolean(res.branchDeleted), worktreePath: tracked.worktreePath, branchName: tracked.branchName };
      }
      const errMsg = res.error || 'worktree_reclaim_failed';
      persistence.markCleanupPending(dispatchId, errMsg);
      return {
        ok: false, removed: false, retryable: res.retryable !== false,
        ...(res.code ? { code: res.code } : {}),
        error: errMsg, dispatchId, worktreePath: tracked.worktreePath, branchName: tracked.branchName,
      };
    } catch (error) {
      const errMsg = String(/** @type {any} */ (error)?.message ?? error);
      persistence.markCleanupPending(dispatchId, errMsg);
      return { ok: false, removed: false, retryable: true, error: errMsg, dispatchId, worktreePath: tracked.worktreePath, branchName: tracked.branchName };
    }
  }

  async function retryPendingCleanups() {
    const pending = persistence.list({ status: 'cleanup_pending' });
    const results = [];
    for (const rec of pending) {
      results.push({ dispatchId: rec.dispatchId, ...(await cleanupWorktree(rec.dispatchId)) });
    }
    return results;
  }

  /** @param {{ includeRetained?: boolean }} [options] */
  async function cleanupAll({ includeRetained = false } = {}) {
    const statuses = includeRetained ? ['active', 'retained', 'cleanup_pending'] : ['active', 'cleanup_pending'];
    const rows = persistence.list({ status: statuses });
    const results = [];
    for (const rec of rows) {
      results.push({ dispatchId: rec.dispatchId, ...(await cleanupWorktree(rec.dispatchId)) });
    }
    return results;
  }

  const verifyWorkerResult = (/** @type {string | readonly string[]} */ verifyCmd, /** @type {{ cwd: string, timeoutMs?: number }} */ opts) => runVerifyCommand(verifyCmd, { ...opts, execCommand });
  const runnerExecGit = typeof execGit === 'function' ? execGit : defaultExecGit;

  return {
    detectGitRepository: (/** @type {string} */ cwd) => detectGitRepository(cwd, { execGit }),
    validateWorkerCwd: (/** @type {string} */ cwd) => validateWorkerCwd(cwd, { metaRoot, dshHome }),
    checkConcurrency,
    prepareWorkerCwd,
    inspectWorktreeChanges,
    markWorktreeRetained,
    verifyWorkerResult,
    cleanupWorktree,
    retryPendingCleanups,
    cleanupAll,
    sweepSettledWorktrees: (opts = {}) => sweepSettledWorktrees({
      metaRoot,
      workStore,
      execGit: (args, gitOpts = {}) => runnerExecGit(args, {
        cwd: gitOpts.cwd ?? '',
        ...(gitOpts.timeoutMs !== undefined ? { timeoutMs: gitOpts.timeoutMs } : {}),
      }),
      ...opts,
    }),
    listTrackedWorktrees: (opts = {}) => persistence.list(opts),
    listActiveWorktrees: () => persistence.list({ status: ['active', 'retained', 'cleanup_pending'] }),
  };
}
