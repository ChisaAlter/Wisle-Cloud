/**
 * Internal hardened Git execution, temporary-index diff (racy-git safe),
 * merge-tree probing, `.worktreeinclude` synchronization, and dirty-baseline
 * helpers for `vendor/dsh-shared/lib/git-worktree.mjs`.
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { copyFile, lstat, mkdir, readFile, realpath, rm, stat, utimes } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { promisify } from 'node:util';
import { stripSafeLocalExtendedPrefix } from './path-guard.mjs';
import { authorizeWorkspaceAccess } from './workspace-access.mjs';

const execFileAsync = promisify(execFile);

export const WORKTREE_INCLUDE_FILE = '.worktreeinclude';
export const DEFAULT_BRANCH_PREFIX = 'bot/';
export const DEFAULT_GIT_TIMEOUT_MS = 120_000;
export const DEFAULT_GIT_MAX_BUFFER = 8 * 1024 * 1024;
export const MAX_DIFF_BYTES = 512 * 1024;
const MAX_INCLUDE_RULES = 200;
const MAX_INCLUDE_FILES = 100;
const MAX_INCLUDE_FILE_BYTES = 10 * 1024 * 1024;
const MAX_CONFLICT_FILES = 20;

export const HEX_SHA_RE = /^[0-9a-f]{40,64}$/i;

/** The 15 inherited `GIT_*` pollution variables stripped before every Git call. */
export const GIT_UNSET_KEYS = Object.freeze([
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_COMMON_DIR',
  'GIT_INDEX_FILE',
  'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES',
  'GIT_CONFIG',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'GIT_CEILING_DIRECTORIES',
  'GIT_PREFIX',
  'GIT_SHALLOW_FILE',
  'GIT_GRAFT_FILE',
  'GIT_REPLACE_REF_BASE',
  'GIT_ATTR_SOURCE',
]);

/** Mandatory hardened `-c` arguments prepended to every Git subprocess invocation. */
export const GIT_HARDENED_ARGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'submodule.recurse=false',
  '-c', 'core.longpaths=true',
]);

/**
 * Create a structured worktree error carrying a stable `.code` and optional `.details`.
 * @param {string} code
 * @param {string} message
 * @param {Record<string, any>} [details]
 * @returns {Error & { code: string, details?: Record<string, any> }}
 */
export function createWorktreeError(code, message, details) {
  const err = /** @type {Error & { code: string, details?: Record<string, any> }} */ (new Error(message));
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

/** @param {unknown} error */
export function messageOf(error) {
  if (error instanceof Error) return error.message;
  return String(error ?? 'unknown error');
}

/**
 * Strip the 15 `GIT_*` environment pollution keys and apply non-interactive defaults
 * plus explicit caller overrides (e.g., `GIT_INDEX_FILE` for isolated indexing).
 * @param {Record<string, string | undefined>} [extra]
 * @param {Record<string, string | undefined>} [baseEnv]
 * @returns {Record<string, string | undefined>}
 */
export function sanitizeGitEnv(extra = {}, baseEnv = process.env) {
  /** @type {Record<string, string | undefined>} */
  const env = { ...baseEnv };
  for (const key of GIT_UNSET_KEYS) delete env[key];
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_LFS_SKIP_SMUDGE = '1';
  env.GIT_NO_LAZY_FETCH = '1';
  env.GCM_INTERACTIVE = 'never';
  env.LC_ALL = 'C';
  for (const [k, v] of Object.entries(extra || {})) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env;
}

/**
 * Validate a Git ref/branch name against flag injection, traversal, and control chars.
 * @param {unknown} raw
 * @returns {string | null}
 */
export function safeBranchOrRefName(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256) return null;
  if (trimmed.startsWith('-') || trimmed.startsWith('/') || trimmed.endsWith('/') || trimmed.endsWith('.')) return null;
  if (trimmed.includes('..') || trimmed.includes('@{') || trimmed.includes('\\') || /[\x00-\x20\x7f~^:?*[\]]/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

/** @param {string} targetPath */
export async function pathExists(targetPath) {
  try {
    await lstat(targetPath);
    return true;
  } catch {
    return false;
  }
}

/** @param {string} targetPath */
export async function isDirectory(targetPath) {
  try {
    return (await stat(targetPath)).isDirectory();
  } catch {
    return false;
  }
}

/** @param {string} candidate */
export async function canonicalDir(candidate) {
  const real = await realpath(candidate).catch(() => resolve(candidate));
  return stripSafeLocalExtendedPrefix(real);
}

/**
 * Normalize an `execFile` failure into a structured Git command result.
 * @param {any} error
 * @param {boolean} trim
 */
function normalizeGitFailure(error, trim) {
  const out = typeof error?.stdout === 'string' ? error.stdout : '';
  const err = typeof error?.stderr === 'string' ? error.stderr : '';
  return {
    ok: false,
    code: typeof error?.code === 'number' ? error.code : null,
    stdout: trim ? out.trim() : out,
    stderr: trim ? err.trim() : err,
    error,
  };
}

/**
 * Create a hardened Git runner bound to optional `gitBin`, `timeoutMs`, and `execGit` override.
 * @param {{ gitBin?: string, timeoutMs?: number, maxBuffer?: number, execGit?: (cwd: string, args: string[], opts: any) => Promise<any> }} [options]
 */
export function createHardenedGitRunner(options = {}) {
  const gitBin = options.gitBin || 'git';
  const timeoutMs = options.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS;
  const maxBuffer = options.maxBuffer ?? DEFAULT_GIT_MAX_BUFFER;
  const customExec = typeof options.execGit === 'function' ? options.execGit : null;

  /**
   * @param {string} cwd
   * @param {string[]} args
   * @param {{ allowFailure?: boolean, env?: Record<string, string | undefined>, trim?: boolean }} [callOpts]
   */
  return async function runGit(cwd, args, { allowFailure = false, env = {}, trim = true } = {}) {
    const effectiveArgs = [...GIT_HARDENED_ARGS, ...args];
    const cleanEnv = sanitizeGitEnv(env);
    try {
      const raw = customExec
        ? await customExec(cwd, effectiveArgs, { env: cleanEnv, timeoutMs, maxBuffer })
        : await execFileAsync(gitBin, effectiveArgs, {
            cwd,
            env: cleanEnv,
            timeout: timeoutMs,
            maxBuffer,
            windowsHide: true,
          });
      const out = String(raw?.stdout ?? '');
      const err = String(raw?.stderr ?? '');
      return { ok: true, code: 0, stdout: trim ? out.trim() : out, stderr: trim ? err.trim() : err };
    } catch (error) {
      const result = normalizeGitFailure(error, trim);
      if (allowFailure) return result;
      const codeLabel = result.code === null ? '' : ` (exit ${result.code})`;
      throw createWorktreeError(
        'GIT_COMMAND_FAILED',
        `git ${args.join(' ')} failed${codeLabel}: ${result.stderr || result.stdout || messageOf(error)}`,
        { exitCode: result.code, stderr: result.stderr },
      );
    }
  };
}

/** @param {ReturnType<typeof createHardenedGitRunner>} runGit @param {string} dir */
export async function gitRepositoryRoot(runGit, dir) {
  const res = await runGit(dir, ['rev-parse', '--show-toplevel'], { allowFailure: true });
  if (res.ok && res.stdout) return stripSafeLocalExtendedPrefix(resolve(res.stdout));
  if (res.code === 128 && /not a git repository/i.test(res.stderr)) return null;
  if (!res.ok) return null;
  return null;
}

/** @param {ReturnType<typeof createHardenedGitRunner>} runGit @param {string} dir */
export async function listGitWorktreePaths(runGit, dir) {
  const res = await runGit(dir, ['worktree', 'list', '--porcelain'], { allowFailure: true });
  if (!res.ok) return [];
  /** @type {string[]} */
  const paths = [];
  for (const line of String(res.stdout || '').split(/\r?\n/)) {
    if (!line.startsWith('worktree ')) continue;
    const raw = line.slice('worktree '.length).trim();
    if (raw) paths.push(stripSafeLocalExtendedPrefix(resolve(raw)));
  }
  return paths;
}

/** @param {ReturnType<typeof createHardenedGitRunner>} runGit @param {string} dir */
export async function gitMainRepositoryRoot(runGit, dir) {
  const paths = await listGitWorktreePaths(runGit, dir);
  return paths[0] ?? null;
}

/** @param {string} numstatOut @param {string} nameStatusOut */
export function parseDiffFiles(numstatOut, nameStatusOut) {
  const statuses = new Map();
  for (const line of String(nameStatusOut || '').split(/\r?\n/).filter(Boolean)) {
    const tab = line.indexOf('\t');
    if (tab === -1) continue;
    const status = line.slice(0, tab).trim().slice(0, 1) || 'M';
    const filePath = line.slice(tab + 1).trim();
    if (filePath) statuses.set(filePath, status);
  }
  const files = [];
  for (const line of String(numstatOut || '').split(/\r?\n/).filter(Boolean)) {
    const parts = line.split('\t');
    if (parts.length < 3) continue;
    const added = parts[0];
    const deleted = parts[1];
    const filePath = parts.slice(2).join('\t').trim();
    if (!filePath) continue;
    const binary = added === '-' || deleted === '-';
    files.push({
      path: filePath,
      status: statuses.get(filePath) || 'M',
      additions: binary ? 0 : Number(added) || 0,
      deletions: binary ? 0 : Number(deleted) || 0,
      ...(binary ? { binary: true } : {}),
    });
  }
  return files;
}

/**
 * Compute full diff (including untracked files) and `treeOid` using an isolated
 * index copy with floored `utimes` (racy-git mitigation) so `.git/index` is never mutated.
 * @param {ReturnType<typeof createHardenedGitRunner>} runGit
 * @param {string} repoDir
 * @param {string} baseRef
 * @param {string} [pathspec]
 */
export async function computeIsolatedIndexDiff(runGit, repoDir, baseRef, pathspec = '') {
  const gitIndexRes = await runGit(repoDir, ['rev-parse', '--git-path', 'index'], { allowFailure: true });
  if (!gitIndexRes.ok || !gitIndexRes.stdout) {
    throw createWorktreeError('GIT_INDEX_NOT_FOUND', `Could not locate git index in ${repoDir}: ${gitIndexRes.stderr}`);
  }
  const realIndexPath = resolve(repoDir, gitIndexRes.stdout);
  const isolatedIndex = join(tmpdir(), `dsh-wt-idx-${crypto.randomUUID()}`);
  const tail = pathspec ? ['--', pathspec] : [];
  try {
    if (await pathExists(realIndexPath)) {
      const indexStat = await stat(realIndexPath);
      await copyFile(realIndexPath, isolatedIndex);
      // Floor mtime to whole seconds (<= real index mtime) so git's racy-git check
      // re-hashes working tree files modified in the same tick with identical size.
      await utimes(isolatedIndex, indexStat.atime, Math.floor(indexStat.mtimeMs / 1000));
    }
    const env = { GIT_INDEX_FILE: isolatedIndex };
    await runGit(repoDir, ['add', '-A', ...tail], { env });
    const tree = await runGit(repoDir, ['write-tree'], { env });
    return await diffGitTrees(runGit, repoDir, baseRef, tree.stdout.trim(), tail);
  } finally {
    await rm(isolatedIndex, { force: true }).catch(() => {
      /* Isolated index file may already be absent. */
    });
  }
}

/** Compare immutable Git trees without checking out or staging a review candidate.
 * @param {ReturnType<typeof createHardenedGitRunner>} runGit @param {string} repoDir
 * @param {string} baseRef @param {string} treeOid @param {string[]} [tail]
 */
export async function diffGitTrees(runGit, repoDir, baseRef, treeOid, tail = []) {
  const args = ['-c', 'core.quotepath=off', 'diff', '--no-renames'];
  const refs = [baseRef, treeOid, ...tail];
  const [numstat, nameStatus, rawDiff] = await Promise.all([
    runGit(repoDir, [...args, '--numstat', ...refs]),
    runGit(repoDir, [...args, '--name-status', ...refs]),
    runGit(repoDir, [...args, ...refs], { trim: false }),
  ]);
  const files = parseDiffFiles(numstat.stdout, nameStatus.stdout);
  const truncated = Buffer.byteLength(rawDiff.stdout, 'utf8') > MAX_DIFF_BYTES;
  return { treeOid, files, diff: truncated ? rawDiff.stdout.slice(0, MAX_DIFF_BYTES) : rawDiff.stdout, truncated };
}

/** @param {string} stdout */
export function parseMergeTreeConflicts(stdout) {
  const lines = String(stdout || '').split(/\r?\n/);
  /** @type {string[]} */
  const files = [];
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) break;
    if (!files.includes(line)) files.push(line);
    if (files.length >= MAX_CONFLICT_FILES) break;
  }
  return files;
}

/**
 * Pollution-free `git merge-tree --write-tree --name-only` probe bound to concrete
 * `(leftOid, rightOid)` commit OIDs.
 * @param {ReturnType<typeof createHardenedGitRunner>} runGit
 * @param {string} repoRoot
 * @param {string} leftRef
 * @param {string} rightRef
 */
export async function probeMergeTreeBound(runGit, repoRoot, leftRef, rightRef) {
  const [leftRes, rightRes] = await Promise.all([
    runGit(repoRoot, ['rev-parse', '--verify', `${leftRef}^{commit}`], { allowFailure: true }),
    runGit(repoRoot, ['rev-parse', '--verify', `${rightRef}^{commit}`], { allowFailure: true }),
  ]);
  const leftOid = leftRes.ok ? leftRes.stdout.trim() : null;
  const rightOid = rightRes.ok ? rightRes.stdout.trim() : null;
  if (!leftOid || !rightOid) {
    return {
      status: 'unavailable',
      clean: false,
      conflictFiles: /** @type {string[]} */ ([]),
      leftOid,
      rightOid,
      mergeTreeOid: null,
    };
  }
  const ancestor = await runGit(repoRoot, ['merge-base', '--is-ancestor', rightOid, leftOid], { allowFailure: true });
  if (ancestor.ok) {
    const leftTreeRes = await runGit(repoRoot, ['rev-parse', '--verify', `${leftOid}^{tree}`], { allowFailure: true });
    return {
      status: 'already_merged',
      clean: true,
      conflictFiles: /** @type {string[]} */ ([]),
      leftOid,
      rightOid,
      mergeTreeOid: leftTreeRes.ok ? leftTreeRes.stdout.trim() : null,
    };
  }
  const probe = await runGit(repoRoot, ['merge-tree', '--write-tree', '--name-only', leftOid, rightOid], {
    allowFailure: true,
    trim: false,
  });
  if (probe.ok) {
    const firstLine = probe.stdout.split(/\r?\n/)[0]?.trim() || '';
    return {
      status: 'clean',
      clean: true,
      conflictFiles: /** @type {string[]} */ ([]),
      leftOid,
      rightOid,
      mergeTreeOid: HEX_SHA_RE.test(firstLine) ? firstLine : null,
    };
  }
  if (probe.code === 1) {
    return {
      status: 'conflicts',
      clean: false,
      conflictFiles: parseMergeTreeConflicts(probe.stdout),
      leftOid,
      rightOid,
      mergeTreeOid: null,
    };
  }
  return {
    status: 'unavailable',
    clean: false,
    conflictFiles: /** @type {string[]} */ ([]),
    leftOid,
    rightOid,
    mergeTreeOid: null,
  };
}

/** @param {string} rawLine */
function sanitizeIncludeRule(rawLine) {
  const trimmed = String(rawLine || '').trim();
  if (!trimmed || trimmed.startsWith('#')) return '';
  const cleaned = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!cleaned || cleaned.startsWith('/') || /^[A-Za-z]:/.test(cleaned) || isAbsolute(cleaned)) return '';
  const segments = cleaned.split('/');
  if (segments.some((part) => !part || part === '..' || part.toLowerCase() === '.git')) return '';
  return cleaned;
}

/** @param {string} includePath @param {string[]} extraGlobs */
async function collectIncludeRules(includePath, extraGlobs) {
  /** @type {string[]} */
  const rules = [];
  const pushRule = (/** @type {string} */ raw) => {
    const cleaned = sanitizeIncludeRule(raw);
    if (cleaned && !rules.includes(cleaned) && rules.length < MAX_INCLUDE_RULES) {
      rules.push(cleaned);
    }
  };
  let info = null;
  try {
    info = await lstat(includePath);
  } catch {
    info = null;
  }
  if (info && info.isFile() && !info.isSymbolicLink() && info.size <= 256 * 1024) {
    const raw = await readFile(includePath, 'utf8').catch(() => '');
    for (const line of raw.split(/\r?\n/)) pushRule(line);
  }
  for (const glob of Array.isArray(extraGlobs) ? extraGlobs : []) pushRule(glob);
  return rules;
}

/**
 * Sync `.worktreeinclude` and optional `includeGlobs` from `repoRoot` into `worktreePath`,
 * authorizing EVERY source read and destination write via `authorizeWorkspaceAccess`.
 * @param {ReturnType<typeof createHardenedGitRunner>} runGit
 * @param {string} repoRoot
 * @param {string} worktreePath
 * @param {string[]} [includeGlobs]
 * @returns {Promise<string[]>}
 */
export async function syncWorktreeIncludeFiles(runGit, repoRoot, worktreePath, includeGlobs = []) {
  const rules = await collectIncludeRules(join(repoRoot, WORKTREE_INCLUDE_FILE), includeGlobs);
  if (rules.length === 0) return [];

  const pathspecs = rules.map((rule) => `:(glob)${rule}`);
  const [ignoredRes, untrackedRes] = await Promise.all([
    runGit(repoRoot, ['ls-files', '--others', '--ignored', '--exclude-standard', '-z', '--', ...pathspecs], {
      allowFailure: true,
      trim: false,
    }),
    runGit(repoRoot, ['ls-files', '--others', '--exclude-standard', '-z', '--', ...pathspecs], {
      allowFailure: true,
      trim: false,
    }),
  ]);
  const candidates = new Set();
  for (const res of [ignoredRes, untrackedRes]) {
    if (!res.ok || !res.stdout) continue;
    for (const entry of res.stdout.split('\0')) {
      const norm = entry.replace(/\\/g, '/').trim();
      if (norm) candidates.add(norm);
    }
  }
  if (candidates.size === 0) return [];

  const [realRepoRoot, realWorktreeRoot] = await Promise.all([
    canonicalDir(repoRoot),
    canonicalDir(worktreePath),
  ]);
  const srcCtx = { trustedRoots: [{ rootId: 'repo', canonicalPath: realRepoRoot, allowGitRepo: false }] };
  const dstCtx = { trustedRoots: [{ rootId: 'worktree', canonicalPath: realWorktreeRoot, allowGitRepo: false }] };

  /** @type {string[]} */
  const copied = [];
  for (const rel of candidates) {
    if (copied.length >= MAX_INCLUDE_FILES) break;
    const srcAuth = authorizeWorkspaceAccess(srcCtx, { tool: 'worktree_include', kind: 'read', rawTargets: [rel] });
    if (!srcAuth.ok) continue;
    const srcPath = srcAuth.resolvedTargets[0].canonicalPath;
    let srcStat;
    try {
      srcStat = await lstat(srcPath);
    } catch {
      continue;
    }
    if (!srcStat.isFile() || srcStat.isSymbolicLink() || srcStat.size > MAX_INCLUDE_FILE_BYTES) continue;

    const dstAuth = authorizeWorkspaceAccess(dstCtx, { tool: 'worktree_include', kind: 'write', rawTargets: [rel] });
    if (!dstAuth.ok) continue;
    const dstPath = dstAuth.resolvedTargets[0].canonicalPath;
    try {
      await mkdir(dirname(dstPath), { recursive: true });
      await copyFile(srcPath, dstPath);
      copied.push(rel);
    } catch {
      /* Skip individual unreadable or conflicting include target without failing prepare. */
    }
  }
  return copied;
}

/**
 * Parse `git status --porcelain -uall -z` output into a workspace-relative dirty set.
 * @param {string} stdout
 * @param {string} pathspec
 * @returns {Set<string>}
 */
function parseDirtyStatusPorcelain(stdout, pathspec) {
  const prefix = pathspec ? `${pathspec.replace(/\/+$/, '')}/` : '';
  /** @param {string} rawPath */
  const toWorkspaceRel = (rawPath) => {
    let norm = String(rawPath || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
    if (!norm) return '';
    if (prefix) {
      if (norm === pathspec) return '';
      if (norm.startsWith(prefix)) norm = norm.slice(prefix.length);
    }
    return norm;
  };
  /** @type {Set<string>} */
  const dirtySet = new Set();
  const tokens = stdout.split('\0');
  for (let i = 0; i < tokens.length; i += 1) {
    const entry = tokens[i];
    if (!entry || entry.length < 4) continue;
    const xy = entry.slice(0, 2);
    const first = toWorkspaceRel(entry.slice(3));
    if (first) dirtySet.add(first);
    if (xy.includes('R') || xy.includes('C')) {
      const second = toWorkspaceRel(tokens[i + 1] || '');
      if (second) dirtySet.add(second);
      i += 1;
    }
  }
  return dirtySet;
}

/**
 * Capture pre-dispatch dirty/untracked file baseline for non-worktree runs.
 * @param {string} workspacePath
 * @param {{ gitBin?: string, execGit?: any }} [options]
 * @returns {Promise<{ available: boolean, repoRoot: string | null, headSha: string | null, dirtyPaths: string[], dirtySet: Set<string>, statusHash: string }>}
 */
export async function captureDirtyBaseline(workspacePath, options = {}) {
  const empty = {
    available: false,
    repoRoot: null,
    headSha: null,
    dirtyPaths: /** @type {string[]} */ ([]),
    dirtySet: new Set(),
    statusHash: '',
  };
  const trimmed = typeof workspacePath === 'string' ? workspacePath.trim() : '';
  if (!trimmed || !(await isDirectory(trimmed))) return empty;

  const runGit = createHardenedGitRunner(options);
  const repoRoot = await gitRepositoryRoot(runGit, trimmed);
  if (!repoRoot) return empty;

  const [realRepoRoot, realWorkspace, headRes] = await Promise.all([
    canonicalDir(repoRoot),
    canonicalDir(trimmed),
    runGit(repoRoot, ['rev-parse', '--verify', 'HEAD'], { allowFailure: true }),
  ]);
  const headSha = headRes.ok && HEX_SHA_RE.test(headRes.stdout) ? headRes.stdout : null;
  const rel = relative(realRepoRoot, realWorkspace).split(sep).join('/');
  const pathspec = rel && rel !== '.' && !rel.startsWith('..') ? rel : '';
  const args = ['-c', 'core.quotepath=off', 'status', '--porcelain', '-uall', '-z'];
  if (pathspec) args.push('--', pathspec);
  const statusRes = await runGit(repoRoot, args, { allowFailure: true, trim: false });
  if (!statusRes.ok) return { ...empty, repoRoot: realRepoRoot, headSha };

  const statusHash = crypto.createHash('sha256').update(statusRes.stdout, 'utf8').digest('hex');
  const dirtySet = parseDirtyStatusPorcelain(statusRes.stdout, pathspec);
  return {
    available: true,
    repoRoot: realRepoRoot,
    headSha,
    dirtyPaths: [...dirtySet].sort(),
    dirtySet,
    statusHash,
  };
}
