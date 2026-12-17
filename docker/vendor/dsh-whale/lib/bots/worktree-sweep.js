/**
 * Secondary periodic cleanup for retained isolated worker worktrees.
 * Preserves #669 exit-time retention and fails closed on any uncertain Git/DB/FS probe.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { GIT_HARDENED_ARGS, sanitizeGitEnv } from 'dsh-shared/git-worktree';

const execFileAsync = promisify(execFile);

const GIT_TIMEOUT_MS = 20_000;
export const DEFAULT_SETTLED_WORKTREE_MS = 7 * 86_400_000;
const MAX_IDLE_SCAN_ENTRIES = 5_000;

/** @param {string[]} args @param {{ cwd?: string, timeoutMs?: number }} [opts] */
async function fallbackExecGit(args, opts = {}) {
  return execFileAsync(
    'git',
    [...GIT_HARDENED_ARGS, '-c', 'protocol.ext.allow=never', ...args],
    {
      cwd: opts.cwd,
      env: sanitizeGitEnv(),
      timeout: opts.timeoutMs ?? GIT_TIMEOUT_MS,
      windowsHide: true,
      maxBuffer: 1024 * 1024,
    },
  );
}

/** @param {string} root @param {string} target */
function isWithinBoundary(root, target) {
  const normRoot = process.platform === 'win32' ? root.toLowerCase() : root;
  const normTarget = process.platform === 'win32' ? target.toLowerCase() : target;
  if (normTarget === normRoot) return true;
  const prefix = normRoot.endsWith(path.sep) ? normRoot : `${normRoot}${path.sep}`;
  return normTarget.startsWith(prefix);
}

/** @param {string} a @param {string} b */
function sameNormalizedPath(a, b) {
  const normA = process.platform === 'win32' ? a.toLowerCase() : a;
  const normB = process.platform === 'win32' ? b.toLowerCase() : b;
  return normA === normB;
}

/** @param {string} rawPath */
function resolveCanonicalPath(rawPath) {
  const resolved = path.resolve(String(rawPath ?? ''));
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    return resolved;
  }
}

/** @param {unknown} err */
function isGitNegativeExit(err) {
  const e = /** @type {any} */ (err);
  return (e?.code ?? e?.status) === 1;
}

/** @param {string} rootPath @returns {number | null} */
function computeDirectoryLatestMtimeMs(rootPath) {
  /** @type {number | null} */
  let latest = null;
  let visited = 0;
  /** @param {string} target @returns {boolean} */
  const walk = (target) => {
    if (visited >= MAX_IDLE_SCAN_ENTRIES) {
      latest = null;
      return false;
    }
    let st;
    try {
      st = fs.lstatSync(target);
    } catch {
      latest = null;
      return false;
    }
    visited += 1;
    if (latest === null || st.mtimeMs > latest) latest = st.mtimeMs;
    if (st.isSymbolicLink() || !st.isDirectory()) return true;
    let entries;
    try {
      entries = fs.readdirSync(target, { withFileTypes: true });
    } catch {
      latest = null;
      return false;
    }
    for (const entry of entries) {
      if (!walk(path.join(target, entry.name))) return false;
    }
    return true;
  };
  return walk(rootPath) ? latest : null;
}

/** @param {{ worktreesRoot?: string | null, metaRoot?: string | null, botsRoot?: string | null }} loc */
function resolveSweepWorktreesRoot({ worktreesRoot = null, metaRoot = null, botsRoot = null }) {
  if (worktreesRoot) {
    const wt = path.resolve(String(worktreesRoot));
    return { worktreesDir: wt, effectiveMetaRoot: metaRoot ? path.resolve(String(metaRoot)) : path.dirname(wt) };
  }
  if (metaRoot) {
    const mr = path.resolve(String(metaRoot));
    return { worktreesDir: path.join(mr, 'worktrees'), effectiveMetaRoot: mr };
  }
  if (botsRoot) {
    const br = path.resolve(String(botsRoot));
    const metaDir = path.basename(br) === '_meta' ? br : path.join(br, '_meta');
    const metaWt = path.join(metaDir, 'worktrees');
    const directWt = path.join(br, 'worktrees');
    if (fs.existsSync(metaWt) || !fs.existsSync(directWt)) {
      return { worktreesDir: metaWt, effectiveMetaRoot: metaDir };
    }
    return { worktreesDir: directWt, effectiveMetaRoot: br };
  }
  return { worktreesDir: null, effectiveMetaRoot: null };
}

/** @param {any} workStore @param {any} db */
function collectOpenDispatchIds(workStore, db) {
  /** @type {Set<string>} */
  const activeSet = new Set();
  if (workStore && typeof workStore.listWork === 'function') {
    for (const row of workStore.listWork({ openOnly: true, limit: 1000 }) ?? []) {
      if (row?.dispatchId) activeSet.add(String(row.dispatchId));
    }
  }
  if (db && typeof db.prepare === 'function') {
    for (const row of db.prepare('SELECT dispatch_id FROM bot_work WHERE closed_at IS NULL').all()) {
      if (row?.dispatch_id) activeSet.add(String(row.dispatch_id));
    }
  }
  return activeSet;
}

/** @param {{ db?: any, workStore?: any, dispatchId: string, activeSet: Set<string> }} params */
function checkActiveWorkOccupancy({ db, workStore, dispatchId, activeSet }) {
  if (activeSet.has(dispatchId)) return { known: true, active: true };
  let known = false;
  if (workStore && typeof workStore.getWorkByDispatch === 'function') {
    known = true;
    const row = workStore.getWorkByDispatch(dispatchId);
    if (row && (row.closedAt === null || row.closedAt === undefined)) {
      return { known: true, active: true };
    }
  }
  if (db && typeof db.prepare === 'function') {
    known = true;
    const row = db.prepare('SELECT closed_at FROM bot_work WHERE dispatch_id = ? ORDER BY created_at DESC LIMIT 1').get(dispatchId);
    if (row && (row.closed_at === null || row.closed_at === undefined)) {
      return { known: true, active: true };
    }
  }
  return { known, active: false };
}

/** @param {{ db?: any, itemsStore?: any, dispatchId: string, worktreePath: string }} params */
function resolveLinkedBotItems({ db, itemsStore, dispatchId, worktreePath }) {
  if (itemsStore && typeof itemsStore.linksTo === 'function') {
    const byDispatch = itemsStore.linksTo('dispatch', dispatchId) ?? [];
    const byWorktree = [
      ...(itemsStore.linksTo('worktree', dispatchId) ?? []),
      ...(itemsStore.linksTo('worktree', worktreePath) ?? []),
    ];
    /** @type {Map<string, any>} */
    const uniq = new Map();
    for (const item of [...byDispatch, ...byWorktree]) {
      if (item?.uid) uniq.set(String(item.uid), item);
    }
    return { known: true, items: [...uniq.values()] };
  }
  if (db && typeof db.prepare === 'function') {
    const rows = db.prepare(`
      SELECT DISTINCT i.uid, i.status
      FROM bot_item_links l
      JOIN bot_items i ON i.uid = l.item_uid
      WHERE (l.kind = 'dispatch' AND l.ref = ?)
         OR (l.kind = 'worktree' AND (l.ref = ? OR l.ref = ?))
    `).all(dispatchId, dispatchId, worktreePath);
    return { known: true, items: rows };
  }
  return { known: false, items: [] };
}

/** @param {typeof fallbackExecGit} execGit @param {string} repoRoot @param {string | null} [preferredRef] */
async function resolveRepoBaseRef(execGit, repoRoot, preferredRef = null) {
  if (preferredRef) {
    try {
      await execGit(['rev-parse', '--verify', preferredRef], { cwd: repoRoot });
      return preferredRef;
    } catch {
      return null;
    }
  }
  try {
    const sym = (await execGit(['symbolic-ref', '--quiet', '--short', 'HEAD'], { cwd: repoRoot })).stdout.trim();
    if (sym) {
      await execGit(['rev-parse', '--verify', sym], { cwd: repoRoot });
      return sym;
    }
  } catch {
    /* Detached HEAD in repoRoot; check conventional default branches. */
  }
  for (const candidate of ['main', 'master', 'HEAD']) {
    try {
      await execGit(['rev-parse', '--verify', candidate], { cwd: repoRoot });
      return candidate;
    } catch {
      /* Candidate ref does not exist; try next. */
    }
  }
  return null;
}

/** @param {typeof fallbackExecGit} execGit @param {string} worktreePath */
async function resolveWorktreeRepoInfo(execGit, worktreePath) {
  const commonDirRes = await execGit(['rev-parse', '--git-common-dir'], { cwd: worktreePath });
  const rawCommonDir = String(commonDirRes?.stdout ?? '').trim();
  if (!rawCommonDir) return { ok: false, reason: 'git_common_dir_unknown', repoRoot: '' };
  const resolvedCommon = path.resolve(worktreePath, rawCommonDir);
  if (path.basename(resolvedCommon) !== '.git') return { ok: false, reason: 'unsupported_git_layout', repoRoot: '' };
  const repoRoot = path.dirname(resolvedCommon);
  if (!repoRoot || !fs.existsSync(repoRoot) || sameNormalizedPath(resolveCanonicalPath(repoRoot), resolveCanonicalPath(worktreePath))) {
    return { ok: false, reason: 'repo_root_unknown', repoRoot: '' };
  }
  return { ok: true, reason: '', repoRoot };
}

/** @param {typeof fallbackExecGit} execGit @param {string} worktreePath */
async function readWorktreeGitSnapshot(execGit, worktreePath) {
  const statusRes = await execGit(['status', '--porcelain'], { cwd: worktreePath });
  const hasDirtyFiles = String(statusRes?.stdout ?? '').split(/\r?\n/u).some((line) => line.trim().length > 0);
  const headSha = String((await execGit(['rev-parse', 'HEAD'], { cwd: worktreePath }))?.stdout ?? '').trim();
  if (!headSha) return { ok: false, reason: 'head_unknown', hasDirtyFiles, headSha: '', branch: null };
  let branch = null;
  try {
    const br = String((await execGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: worktreePath }))?.stdout ?? '').trim();
    branch = br && br !== 'HEAD' ? br : null;
  } catch {
    branch = null;
  }
  return { ok: true, reason: '', hasDirtyFiles, headSha, branch };
}

/** @param {{ execGit: typeof fallbackExecGit, repoRoot: string, headSha: string, preferredBaseRef: string | null }} params */
async function checkMergedIntoBase({ execGit, repoRoot, headSha, preferredBaseRef }) {
  const resolvedBase = await resolveRepoBaseRef(execGit, repoRoot, preferredBaseRef);
  if (!resolvedBase) return { merged: false, uncertain: false };
  try {
    await execGit(['merge-base', '--is-ancestor', headSha, resolvedBase], { cwd: repoRoot });
    return { merged: true, uncertain: false };
  } catch (mergeErr) {
    return isGitNegativeExit(mergeErr)
      ? { merged: false, uncertain: false }
      : { merged: false, uncertain: true };
  }
}

/** @param {{ db: any, itemsStore: any, dispatchId: string, worktreePath: string, now: number, settledMs: number }} params */
function checkClosedItemsIdle({ db, itemsStore, dispatchId, worktreePath, now, settledMs }) {
  const linked = resolveLinkedBotItems({ db, itemsStore, dispatchId, worktreePath });
  if (!linked.known || linked.items.length === 0) return { eligible: false, uncertain: false, reason: '' };
  const allClosed = linked.items.every((/** @type {any} */ it) => it?.status === 'done' || it?.status === 'canceled');
  if (!allClosed) return { eligible: false, uncertain: false, reason: '' };
  const latestMtime = computeDirectoryLatestMtimeMs(worktreePath);
  if (latestMtime === null) return { eligible: false, uncertain: true, reason: 'mtime_probe_uncertain' };
  return (now - latestMtime) > settledMs
    ? { eligible: true, uncertain: false, reason: 'closed_items_idle' }
    : { eligible: false, uncertain: false, reason: '' };
}

/** @param {any} ctx */
async function evaluateAndSweepEntry(ctx) {
  const { dispatchId, worktreePath, db, workStore, itemsStore, execGit, preferredBaseRef, now, settledMs, activeSet } = ctx;
  const activeCheck = checkActiveWorkOccupancy({ db, workStore, dispatchId, activeSet });
  if (!activeCheck.known) return { kind: 'skipped', reason: 'work_store_unavailable' };
  if (activeCheck.active) return { kind: 'skipped', reason: 'active_work' };

  const repoInfo = await resolveWorktreeRepoInfo(execGit, worktreePath);
  if (!repoInfo.ok) return { kind: 'skipped', reason: repoInfo.reason };

  const gitSnap = await readWorktreeGitSnapshot(execGit, worktreePath);
  if (!gitSnap.ok) return { kind: 'skipped', reason: gitSnap.reason };

  let sweepReason = null;
  if (!gitSnap.hasDirtyFiles) {
    const mergeCheck = await checkMergedIntoBase({
      execGit, repoRoot: repoInfo.repoRoot, headSha: gitSnap.headSha, preferredBaseRef,
    });
    if (mergeCheck.uncertain) return { kind: 'skipped', reason: 'merge_probe_uncertain' };
    if (mergeCheck.merged) sweepReason = 'merged_into_base';
  }
  if (!sweepReason) {
    const idleCheck = checkClosedItemsIdle({ db, itemsStore, dispatchId, worktreePath, now, settledMs });
    if (idleCheck.uncertain) return { kind: 'skipped', reason: idleCheck.reason };
    if (idleCheck.eligible) sweepReason = idleCheck.reason;
  }
  if (!sweepReason) {
    return { kind: 'skipped', reason: gitSnap.hasDirtyFiles ? 'retained_unsettled_or_recent' : 'unmerged_or_unlinked' };
  }

  await execGit(['worktree', 'remove', '--force', worktreePath], { cwd: repoInfo.repoRoot });
  await execGit(['worktree', 'prune'], { cwd: repoInfo.repoRoot }).catch(() => {
    /* Best-effort git worktree metadata prune after removal. */
  });
  workStore?.markWorktreeCleaned?.(dispatchId, now);
  if (!workStore?.markWorktreeCleaned && db && typeof db.prepare === 'function') {
    try {
      db.prepare("UPDATE bot_worktrees SET status = 'cleaned', cleanup_error = NULL, updated_at = ? WHERE dispatch_id = ?")
        .run(now, dispatchId);
    } catch {
      /* Ignore when legacy schema lacks bot_worktrees. */
    }
  }
  return { kind: 'removed', reason: sweepReason, branch: gitSnap.branch };
}

/** @param {import('node:fs').Dirent} entry @param {string} resolvedWtRoot */
function resolveValidSweepEntry(entry, resolvedWtRoot) {
  if (entry.isSymbolicLink() || !entry.isDirectory() || !entry.name || entry.name.startsWith('.')) {
    return null;
  }
  const dispatchId = entry.name;
  const worktreePath = path.join(resolvedWtRoot, dispatchId);
  if (!isWithinBoundary(resolvedWtRoot, worktreePath) || worktreePath === resolvedWtRoot) {
    return { dispatchId, worktreePath, outside: true };
  }
  return { dispatchId, worktreePath, outside: false };
}

/** @param {import('node:fs').Dirent} entry @param {any} ctx */
async function processSweepDirectoryEntry(entry, ctx) {
  const info = resolveValidSweepEntry(entry, ctx.resolvedWtRoot);
  if (!info) return null;
  if (info.outside) {
    return {
      scanned: false,
      kind: /** @type {const} */ ('skipped'),
      entry: { dispatchId: info.dispatchId, worktreePath: info.worktreePath, reason: 'outside_boundary' },
    };
  }
  try {
    const outcome = await evaluateAndSweepEntry({
      dispatchId: info.dispatchId,
      worktreePath: info.worktreePath,
      db: ctx.db,
      workStore: ctx.workStore,
      itemsStore: ctx.itemsStore,
      execGit: ctx.execGit,
      preferredBaseRef: ctx.preferredBaseRef,
      now: ctx.now,
      settledMs: ctx.settledMs,
      activeSet: ctx.activeSet,
    });
    if (outcome.kind === 'removed') {
      return {
        scanned: true,
        kind: /** @type {const} */ ('removed'),
        entry: { dispatchId: info.dispatchId, worktreePath: info.worktreePath, reason: outcome.reason, branch: outcome.branch ?? null },
      };
    }
    return {
      scanned: true,
      kind: /** @type {const} */ ('skipped'),
      entry: { dispatchId: info.dispatchId, worktreePath: info.worktreePath, reason: outcome.reason },
    };
  } catch {
    return {
      scanned: true,
      kind: /** @type {const} */ ('skipped'),
      entry: { dispatchId: info.dispatchId, worktreePath: info.worktreePath, reason: 'probe_failed' },
    };
  }
}

/** @param {any} raw */
function buildSweepContext(raw) {
  const params = raw || {};
  const now = params.now !== undefined ? params.now : Date.now();
  const settledMs = params.settledMs !== undefined ? params.settledMs : DEFAULT_SETTLED_WORKTREE_MS;
  const { worktreesDir } = resolveSweepWorktreesRoot({
    worktreesRoot: params.worktreesRoot || null,
    metaRoot: params.metaRoot || null,
    botsRoot: params.botsRoot || null,
  });
  return {
    now,
    settledMs,
    worktreesDir,
    db: params.db || null,
    workStore: params.workStore || null,
    itemsStore: params.itemsStore || null,
    preferredBaseRef: params.baseRef || null,
    execGit: typeof params.execGit === 'function' ? params.execGit : fallbackExecGit,
  };
}

/**
 * Periodically sweep retained isolated worktrees left on disk after worker exit.
 * Preserves local Git branches (never runs `git branch -d/-D`) and preserves #669
 * exit-time retention. Fails closed on any uncertain Git, DB, or filesystem probe.
 *
 * @param {{
 *   now?: number,
 *   db?: any,
 *   botsStore?: any,
 *   workStore?: any,
 *   itemsStore?: any,
 *   botsRoot?: string | null,
 *   metaRoot?: string | null,
 *   worktreesRoot?: string | null,
 *   baseRef?: string | null,
 *   execGit?: typeof fallbackExecGit,
 *   settledMs?: number,
 * }} [params]
 */
export async function sweepSettledWorktrees(params) {
  const cfg = buildSweepContext(params);
  if (!Number.isFinite(cfg.now) || !Number.isFinite(cfg.settledMs) || cfg.settledMs < 0) {
    return { scanned: 0, removed: [], skipped: [{ reason: 'invalid_sweep_window' }] };
  }
  if (!cfg.worktreesDir || !fs.existsSync(cfg.worktreesDir)) {
    return { scanned: 0, removed: [], skipped: [] };
  }

  let dirEntries;
  try {
    dirEntries = fs.readdirSync(cfg.worktreesDir, { withFileTypes: true });
  } catch {
    return { scanned: 0, removed: [], skipped: [{ reason: 'worktrees_dir_unreadable' }] };
  }

  const sweepCtx = {
    ...cfg,
    resolvedWtRoot: path.resolve(cfg.worktreesDir),
    activeSet: collectOpenDispatchIds(cfg.workStore, cfg.db),
  };
  /** @type {Array<{ dispatchId: string, worktreePath: string, reason: string, branch: string | null }>} */
  const removed = [];
  /** @type {Array<{ dispatchId: string, worktreePath: string, reason: string }>} */
  const skipped = [];
  let scanned = 0;

  for (const entry of dirEntries) {
    const step = await processSweepDirectoryEntry(entry, sweepCtx);
    if (!step) continue;
    if (step.scanned) scanned += 1;
    if (step.kind === 'removed') removed.push(step.entry);
    else skipped.push(step.entry);
  }

  return { scanned, removed, skipped };
}
