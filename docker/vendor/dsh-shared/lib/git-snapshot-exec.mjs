/**
 * Low-level hardened Git subprocess, symlink/path guard, filter neutralization,
 * and local transaction ledger primitives for `vendor/dsh-shared/lib/git-snapshot-core.mjs`.
 *
 * Pure Node.js leaf module with ZERO Electron, `src/`, or cloud-service dependencies.
 */

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const HANDOFF_REF_PREFIX = 'refs/wisle/handoff/';
export const SUBAGENT_SEED_REF_PREFIX = 'refs/wisle/subagent-seed/';
export const VALID_REF_DOMAINS = Object.freeze({
  handoff: HANDOFF_REF_PREFIX,
  'subagent-seed': SUBAGENT_SEED_REF_PREFIX,
});

export const HEX_SHA_RE = /^[0-9a-f]{40,64}$/i;
export const SAFE_SNAPSHOT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export const DEFAULT_GIT_TIMEOUT_MS = 60_000;
export const DEFAULT_PACK_MAX_BYTES = 32 * 1024 * 1024;
export const GIT_SAFE_PREFIX = Object.freeze([
  '-c',
  'core.hooksPath=/dev/null',
  '-c',
  'core.fsmonitor=false',
  '-c',
  'submodule.recurse=false',
]);

const LEDGER_FILENAME = 'wisle-snapshot-ledger.json';
const LEDGER_LOCK_FILENAME = 'wisle-snapshot-ledger.lock';
const LEDGER_LOCK_STALE_MS = 30_000;
const LEDGER_LOCK_TIMEOUT_MS = 5_000;
const LEDGER_WAIT_ARRAY = new Int32Array(new SharedArrayBuffer(4));
const BLOCKED_ENV_PREFIXES = ['ELECTRON_', 'npm_config_', 'NPM_CONFIG_'];
const BLOCKED_ENV_KEYS = new Set([
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'GIT_ASKPASS',
  'SSH_ASKPASS',
  'GIT_SSH_COMMAND',
  'GIT_EXTERNAL_DIFF',
  'GIT_PAGER',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'DEEPSEEK_API_KEY',
]);

/**
 * Create a structured snapshot/git error with stable `.code` and optional `.details`.
 * @param {string} code
 * @param {string} message
 * @param {Record<string, any>} [details]
 * @returns {Error & { code: string, details?: Record<string, any> }}
 */
export function createSnapshotError(code, message, details) {
  const err = /** @type {Error & { code: string, details?: Record<string, any> }} */ (new Error(message));
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

/**
 * Validate a snapshot/worktree identifier.
 * @param {unknown} raw
 * @param {string} [fieldName]
 * @returns {string}
 */
export function normalizeSnapshotId(raw, fieldName = 'snapshotId') {
  if (typeof raw !== 'string') {
    throw createSnapshotError('VALIDATION_ERROR', `Invalid ${fieldName}: ${String(raw)}`);
  }
  const trimmed = raw.trim();
  if (!SAFE_SNAPSHOT_ID_RE.test(trimmed) || trimmed.includes('..')) {
    throw createSnapshotError('VALIDATION_ERROR', `Invalid ${fieldName}: ${String(raw)}`);
  }
  return trimmed;
}

/**
 * Validate a git ref name for safe checkout/rev-parse usage (no flag injection or traversal).
 * @param {unknown} raw
 * @returns {string | null}
 */
export function safeGitRefName(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256) return null;
  if (trimmed.startsWith('-') || trimmed.startsWith('/') || trimmed.endsWith('/') || trimmed.endsWith('.')) return null;
  if (trimmed.includes('..') || trimmed.includes('@{') || trimmed.includes('\\') || /[\x00-\x20\x7f~^:?*[\]]/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

/**
 * Build a strictly domain-partitioned ref name (`refs/wisle/handoff/<id>` or `refs/wisle/subagent-seed/<id>`).
 * @param {string} snapshotId
 * @param {'handoff' | 'subagent-seed'} [domain]
 * @returns {string}
 */
export function buildSnapshotRefName(snapshotId, domain = 'handoff') {
  const prefix = VALID_REF_DOMAINS[domain];
  if (!prefix) {
    throw createSnapshotError('VALIDATION_ERROR', `Unsupported snapshot ref domain: ${String(domain)}`);
  }
  const cleanId = normalizeSnapshotId(snapshotId, 'snapshotId');
  return `${prefix}${cleanId}`;
}

/**
 * Canonical path key for comparing filesystem and `git worktree list` paths.
 * @param {string} target
 * @returns {string}
 */
export function canonicalPathKey(target) {
  let resolved = path.resolve(target);
  try {
    resolved = fs.realpathSync.native(resolved);
  } catch {
    // Non-existent target falls back to lexical resolved path.
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Check whether `candidate` is equal to or strictly inside `root` (case-aware per OS).
 * @param {string} root
 * @param {string} candidate
 * @returns {boolean}
 */
export function isPathInside(root, candidate) {
  const normRoot = process.platform === 'win32' ? path.resolve(root).toLowerCase() : path.resolve(root);
  const normCand = process.platform === 'win32' ? path.resolve(candidate).toLowerCase() : path.resolve(candidate);
  const rel = path.relative(normRoot, normCand);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

/**
 * Check whether any segment of `targetPath` is `.git`.
 * @param {string} targetPath
 * @returns {boolean}
 */
export function hasGitDirSegment(targetPath) {
  const parts = path.resolve(targetPath).split(path.sep);
  return parts.some((seg) => (process.platform === 'win32' ? seg.toLowerCase() : seg) === '.git');
}

/** @param {string} rootDir @param {string} label */
function resolveRealNonSymlinkRoot(rootDir, label) {
  try {
    if (fs.lstatSync(rootDir).isSymbolicLink()) {
      throw createSnapshotError('SYMLINK_FORBIDDEN', `${label} root must not be a symlink: ${rootDir}`);
    }
    return fs.realpathSync.native(rootDir);
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && err.code === 'SYMLINK_FORBIDDEN') throw err;
    throw createSnapshotError('VALIDATION_ERROR', `${label} root does not exist: ${rootDir}`);
  }
}

/** @param {string} rootReal @param {string} resolvedTarget @param {string} label */
function walkSegmentsNoSymlink(rootReal, resolvedTarget, label) {
  const rel = path.relative(rootReal, resolvedTarget);
  if (!rel) return;
  let cursor = rootReal;
  for (const seg of rel.split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, seg);
    let st;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw createSnapshotError('SYMLINK_FORBIDDEN', `${label} traverses a symlink or junction: ${cursor}`);
    }
    if (!isPathInside(rootReal, fs.realpathSync.native(cursor))) {
      throw createSnapshotError('SYMLINK_FORBIDDEN', `${label} realpath escapes root: ${cursor}`);
    }
  }
}

/**
 * Reject symlinks/junctions at `targetPath` (if it exists) and verify real containment inside `rootDir`.
 * Mirrors `dsh-acp/lib/isolation.js` symlink escape defense.
 * @param {string} rootDir
 * @param {string} targetPath
 * @param {string} [label]
 * @returns {string}
 */
export function assertNoSymlinkContainment(rootDir, targetPath, label = 'path') {
  if (typeof rootDir !== 'string' || !rootDir.trim() || typeof targetPath !== 'string' || !targetPath.trim()) {
    throw createSnapshotError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  if (/[\0\r\n]/.test(rootDir) || /[\0\r\n]/.test(targetPath)) {
    throw createSnapshotError('VALIDATION_ERROR', `${label} contains illegal control characters`);
  }
  const rootLex = path.resolve(rootDir);
  const rootReal = resolveRealNonSymlinkRoot(rootDir, label);
  const targetLex = path.resolve(targetPath);
  let rel;
  if (isPathInside(rootLex, targetLex)) {
    rel = path.relative(rootLex, targetLex);
  } else if (isPathInside(rootReal, targetLex)) {
    rel = path.relative(rootReal, targetLex);
  } else {
    throw createSnapshotError('WORKSPACE_UNAUTHORIZED', `${label} escapes root ${rootReal}: ${targetPath}`);
  }
  const normalizedTarget = rel ? path.join(rootReal, rel) : rootReal;
  if (hasGitDirSegment(normalizedTarget)) {
    throw createSnapshotError('WORKSPACE_UNAUTHORIZED', `${label} must not target .git metadata`);
  }
  walkSegmentsNoSymlink(rootReal, normalizedTarget, label);
  return normalizedTarget;
}

/**
 * Build a clean non-interactive environment for git child processes.
 * @param {NodeJS.ProcessEnv} [overrides]
 * @returns {NodeJS.ProcessEnv}
 */
export function buildCleanGitEnv(overrides = {}) {
  /** @type {NodeJS.ProcessEnv} */
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (BLOCKED_ENV_KEYS.has(k)) continue;
    if (BLOCKED_ENV_PREFIXES.some((prefix) => k.startsWith(prefix))) continue;
    env[k] = v;
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GCM_INTERACTIVE = 'never';
  env.LC_ALL = 'C';
  env.GIT_OPTIONAL_LOCKS = '0';
  for (const [k, v] of Object.entries(overrides || {})) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env;
}

/**
 * Best-effort direct child termination without desktop-shell coupling.
 * @param {import('node:child_process').ChildProcess} child
 */
function stopGitChild(child) {
  if (!child || !child.pid) return;
  try {
    child.kill('SIGTERM');
  } catch {
    // Already exited or inaccessible.
  }
  try {
    child.kill('SIGKILL');
  } catch {
    // Already exited.
  }
}

/**
 * @typedef {object} GitExecResult
 * @property {number} code
 * @property {string} stdout
 * @property {Buffer} stdoutBuffer
 * @property {string} stderr
 * @property {boolean} timedOut
 * @property {boolean} missing
 */

/**
 * Spawn git with hardened `-c core.hooksPath=/dev/null -c core.fsmonitor=false` prefix,
 * sanitized env, timeout, and output size cap.
 * @param {string} cwd
 * @param {string[]} args
 * @param {{
 *   input?: Buffer | string,
 *   binary?: boolean,
 *   env?: NodeJS.ProcessEnv,
 *   timeoutMs?: number,
 *   maxBytes?: number,
 *   gitBin?: string,
 *   prependSafePrefix?: boolean,
 * }} [options]
 * @returns {Promise<GitExecResult>}
 */
export function runGitHardened(cwd, args, options = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_PACK_MAX_BYTES;
  const cmd = options.gitBin || 'git';
  const finalArgs = options.prependSafePrefix === false ? [...args] : [...GIT_SAFE_PREFIX, ...args];

  return new Promise((resolve) => {
    let settled = false;
    const finish = (/** @type {GitExecResult} */ result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const child = spawn(cmd, finalArgs, {
      cwd,
      windowsHide: true,
      shell: false,
      stdio: [options.input !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
      env: buildCleanGitEnv(options.env),
    });

    /** @type {Buffer[]} */
    const outChunks = [];
    /** @type {Buffer[]} */
    const errChunks = [];
    let outBytes = 0;
    let errBytes = 0;
    let overflowed = false;

    const timer = setTimeout(() => {
      stopGitChild(child);
      const outBuf = Buffer.concat(outChunks);
      finish({
        code: -1,
        stdout: options.binary ? '' : outBuf.toString('utf8'),
        stdoutBuffer: outBuf,
        stderr: 'git command timed out',
        timedOut: true,
        missing: false,
      });
    }, timeoutMs);

    if (child.stdout) {
      child.stdout.on('data', (/** @type {Buffer} */ chunk) => {
        outBytes += chunk.length;
        if (outBytes > maxBytes) {
          if (!overflowed) {
            overflowed = true;
            stopGitChild(child);
          }
          return;
        }
        outChunks.push(chunk);
      });
    }
    if (child.stderr) {
      child.stderr.on('data', (/** @type {Buffer} */ chunk) => {
        errBytes += chunk.length;
        if (errBytes <= maxBytes) errChunks.push(chunk);
      });
    }
    child.on('error', (error) => {
      const code = 'code' in error && typeof error.code === 'string' ? error.code : '';
      const outBuf = Buffer.concat(outChunks);
      finish({
        code: -1,
        stdout: options.binary ? '' : outBuf.toString('utf8'),
        stdoutBuffer: outBuf,
        stderr: error.message,
        timedOut: false,
        missing: code === 'ENOENT',
      });
    });
    child.on('close', (code) => {
      const outBuf = Buffer.concat(outChunks);
      const errStr = Buffer.concat(errChunks).toString('utf8');
      finish({
        code: overflowed ? -1 : (code ?? 1),
        stdout: options.binary ? '' : outBuf.toString('utf8'),
        stdoutBuffer: outBuf,
        stderr: overflowed ? 'git output exceeded maxBytes' : errStr,
        timedOut: false,
        missing: false,
      });
    });
    if (options.input !== undefined && child.stdin) {
      child.stdin.on('error', () => {
        // Broken pipe is surfaced via child close code/stderr.
      });
      child.stdin.end(options.input);
    }
  });
}

/**
 * Execute hardened git command and throw `GIT_COMMAND_FAILED` on non-zero exit.
 * @param {string} cwd
 * @param {string[]} args
 * @param {Parameters<typeof runGitHardened>[2]} [options]
 * @returns {Promise<GitExecResult>}
 */
export async function execGitHardened(cwd, args, options = {}) {
  const result = await runGitHardened(cwd, args, options);
  if (result.code !== 0) {
    throw createSnapshotError(
      'GIT_COMMAND_FAILED',
      `git ${args[0] || ''} failed (${result.code}): ${result.stderr.trim() || result.stdout.trim() || 'unknown error'}`,
    );
  }
  return result;
}

/**
 * Build `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` env overrides
 * neutralizing every configured `filter.<name>.{clean,smudge,process,required}` driver
 * in `repoCwd`, preserving any inherited `GIT_CONFIG_*` entries.
 * @param {string} repoCwd
 * @param {NodeJS.ProcessEnv} [baseEnv]
 * @param {string} [gitBin]
 * @returns {Promise<NodeJS.ProcessEnv>}
 */
export async function buildNoFilterEnv(repoCwd, baseEnv = {}, gitBin) {
  const res = await runGitHardened(
    repoCwd,
    ['config', '--null', '--name-only', '--get-regexp', '^filter\\.'],
    { env: baseEnv, gitBin },
  );
  if (res.code !== 0 && res.code !== 1) {
    throw createSnapshotError(
      'GIT_CONFIG_FAILED',
      `Failed to inspect git filter config (${res.code}): ${res.stderr.trim() || 'unknown error'}`,
    );
  }
  const drivers = new Set();
  if (res.code === 0 && res.stdout) {
    for (const key of res.stdout.split('\0')) {
      if (!key) continue;
      const m = /^filter\.(.+)\.(clean|smudge|process|required)$/i.exec(key);
      if (m && m[1]) drivers.add(m[1]);
    }
  }
  /** @type {NodeJS.ProcessEnv} */
  const out = { ...baseEnv };
  if (drivers.size === 0) return out;

  const existingCountRaw = out.GIT_CONFIG_COUNT ?? process.env.GIT_CONFIG_COUNT ?? '0';
  let idx = Number.parseInt(String(existingCountRaw), 10);
  if (!Number.isFinite(idx) || idx < 0) idx = 0;

  for (const name of drivers) {
    for (const [suffix, val] of [
      ['clean', ''],
      ['smudge', ''],
      ['process', ''],
      ['required', 'false'],
    ]) {
      out[`GIT_CONFIG_KEY_${idx}`] = `filter.${name}.${suffix}`;
      out[`GIT_CONFIG_VALUE_${idx}`] = val;
      idx += 1;
    }
  }
  out.GIT_CONFIG_COUNT = String(idx);
  return out;
}

/**
 * Deterministic author/committer env for synthetic `commit-tree` calls.
 * @param {string} indexFile
 * @param {string} [identityLabel]
 * @returns {NodeJS.ProcessEnv}
 */
export function syntheticCommitEnv(indexFile, identityLabel = 'Wisle Handoff') {
  return {
    GIT_INDEX_FILE: indexFile,
    GIT_AUTHOR_NAME: process.env.GIT_AUTHOR_NAME || identityLabel,
    GIT_AUTHOR_EMAIL: process.env.GIT_AUTHOR_EMAIL || 'handoff@wisle.local',
    GIT_COMMITTER_NAME: process.env.GIT_COMMITTER_NAME || identityLabel,
    GIT_COMMITTER_EMAIL: process.env.GIT_COMMITTER_EMAIL || 'handoff@wisle.local',
  };
}

/**
 * Parse `git status --porcelain=v1 -z -uall` output into sorted file categories + status SHA-256.
 * @param {Buffer} stdoutBuffer
 * @returns {{ stagedFiles: string[], unstagedFiles: string[], untrackedFiles: string[], dirtyFiles: string[], statusHash: string }}
 */
export function parsePorcelainZ(stdoutBuffer) {
  const statusHash = crypto.createHash('sha256').update(stdoutBuffer).digest('hex');
  const tokens = stdoutBuffer.toString('utf8').split('\0');
  const staged = new Set();
  const unstaged = new Set();
  const untracked = new Set();
  const dirty = new Set();
  for (let i = 0; i < tokens.length; i += 1) {
    const entry = tokens[i];
    if (!entry || entry.length < 4) continue;
    const x = entry[0];
    const y = entry[1];
    const filePath = entry.slice(3);
    if (x === '?' && y === '?') {
      untracked.add(filePath);
      dirty.add(filePath);
      continue;
    }
    if (x === '!' && y === '!') continue;
    if (x !== ' ') staged.add(filePath);
    if (y !== ' ') unstaged.add(filePath);
    dirty.add(filePath);
    if (x === 'R' || x === 'C' || y === 'R' || y === 'C') i += 1;
  }
  return {
    stagedFiles: [...staged].sort(),
    unstagedFiles: [...unstaged].sort(),
    untrackedFiles: [...untracked].sort(),
    dirtyFiles: [...dirty].sort(),
    statusHash,
  };
}

/**
 * Resolve `.git` directory and common git directory for `repoCwd`.
 * @param {string} repoCwd
 * @param {string} [gitBin]
 * @returns {Promise<{ gitDir: string, commonDir: string, topLevel: string }>}
 */
export async function resolveRepoDirs(repoCwd, gitBin) {
  const inside = await execGitHardened(repoCwd, ['rev-parse', '--is-inside-work-tree'], { gitBin });
  if (inside.stdout.trim() !== 'true') {
    throw createSnapshotError('NOT_A_GIT_REPO', `Path is not inside a git work tree: ${repoCwd}`);
  }
  const [gitDirRes, commonDirRes, topRes] = await Promise.all([
    execGitHardened(repoCwd, ['rev-parse', '--git-dir'], { gitBin }),
    execGitHardened(repoCwd, ['rev-parse', '--git-common-dir'], { gitBin }),
    execGitHardened(repoCwd, ['rev-parse', '--show-toplevel'], { gitBin }),
  ]);
  return {
    gitDir: path.resolve(repoCwd, gitDirRes.stdout.trim()),
    commonDir: path.resolve(repoCwd, commonDirRes.stdout.trim()),
    topLevel: path.resolve(topRes.stdout.trim()),
  };
}

/**
 * Resolve `HEAD` commit SHA or `null` when unborn.
 * @param {string} repoCwd
 * @param {string} [gitBin]
 * @returns {Promise<string | null>}
 */
export async function resolveOptionalHeadSha(repoCwd, gitBin) {
  const res = await runGitHardened(repoCwd, ['rev-parse', '--verify', 'HEAD'], { gitBin });
  if (res.code !== 0) return null;
  const sha = res.stdout.trim();
  return HEX_SHA_RE.test(sha) ? sha : null;
}

/**
 * Parse `git worktree list --porcelain` into canonical worktree paths.
 * @param {string} repoCwd
 * @param {string} [gitBin]
 * @returns {Promise<Array<{ path: string, key: string }>>}
 */
export async function listWorktreeEntries(repoCwd, gitBin) {
  const res = await execGitHardened(repoCwd, ['worktree', 'list', '--porcelain'], { gitBin });
  /** @type {Array<{ path: string, key: string }>} */
  const entries = [];
  for (const line of res.stdout.split(/\r?\n/)) {
    if (!line.startsWith('worktree ')) continue;
    const rawPath = line.slice('worktree '.length).trim();
    if (!rawPath) continue;
    entries.push({ path: path.resolve(rawPath), key: canonicalPathKey(rawPath) });
  }
  return entries;
}

/**
 * Ensure a worktree root located inside `topLevel` is excluded in `<commonDir>/info/exclude`
 * without mutating tracked `.gitignore`.
 * @param {string} commonDir
 * @param {string} topLevel
 * @param {string} worktreeRoot
 */
export function ensureInfoExcludeEntry(commonDir, topLevel, worktreeRoot) {
  let realTop;
  let realRoot;
  try {
    realTop = fs.realpathSync.native(topLevel);
    realRoot = fs.realpathSync.native(worktreeRoot);
  } catch {
    return false;
  }
  if (!isPathInside(realTop, realRoot) || canonicalPathKey(realTop) === canonicalPathKey(realRoot)) {
    return false;
  }
  const rel = path.relative(realTop, realRoot).replaceAll('\\', '/').replace(/^\/+|\/+$/g, '');
  if (!rel || rel === '..' || rel.startsWith('../')) return false;
  const pattern = `/${rel}/`;
  const infoDir = path.join(commonDir, 'info');
  const excludeFile = path.join(infoDir, 'exclude');
  fs.mkdirSync(infoDir, { recursive: true });
  const existing = fs.existsSync(excludeFile) ? fs.readFileSync(excludeFile, 'utf8') : '';
  const lines = existing.split(/\r?\n/).map((l) => l.trim());
  if (lines.includes(pattern) || lines.includes(`${rel}/`)) return false;
  const prefix = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
  fs.appendFileSync(excludeFile, `${prefix}${pattern}\n`, 'utf8');
  return true;
}

/**
 * Run a callback with a dedicated temp directory that is always deleted in `finally`.
 * @template T
 * @param {string} prefix
 * @param {(tmpDir: string) => Promise<T>} fn
 * @returns {Promise<T>}
 */
export async function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    try {
      await fs.promises.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 30 });
    } catch {
      // Best-effort cleanup on locked Windows handles.
    }
  }
}

/**
 * Atomic file write helper without desktop-shell coupling.
 * @param {string} filePath
 * @param {Buffer | string} content
 * @param {number} [mode]
 */
export function atomicWriteSync(filePath, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { mode });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore temp unlink error */ }
    throw err;
  }
}

/**
 * Read local transaction owner ledger stored in `<commonDir>/wisle-snapshot-ledger.json`.
 * @param {string} commonDir
 * @returns {{ version: 1, records: Record<string, Record<string, any>> }}
 */
export function readSnapshotLedger(commonDir) {
  const ledgerPath = path.join(commonDir, LEDGER_FILENAME);
  try {
    const raw = fs.readFileSync(ledgerPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && parsed.records && typeof parsed.records === 'object') {
      return { version: 1, records: parsed.records };
    }
  } catch {
    // Missing or unreadable ledger initializes clean.
  }
  return { version: 1, records: {} };
}

/** @param {string} lockPath */
function tryClearStaleLock(lockPath) {
  try {
    const st = fs.statSync(lockPath);
    if (Date.now() - st.mtimeMs > LEDGER_LOCK_STALE_MS) {
      fs.rmSync(lockPath, { force: true });
      return true;
    }
    return false;
  } catch {
    return true;
  }
}

/**
 * Execute `fn` under an exclusive lockfile `<commonDir>/wisle-snapshot-ledger.lock`.
 * @template T
 * @param {string} commonDir
 * @param {() => T} fn
 * @returns {T}
 */
function withSnapshotLedgerLock(commonDir, fn) {
  fs.mkdirSync(commonDir, { recursive: true });
  const lockPath = path.join(commonDir, LEDGER_LOCK_FILENAME);
  const deadline = Date.now() + LEDGER_LOCK_TIMEOUT_MS;
  let fd = null;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeFileSync(fd, `${process.pid}:${Date.now()}\n`);
    } catch (err) {
      if (!err || typeof err !== 'object' || !('code' in err) || err.code !== 'EEXIST') throw err;
      if (tryClearStaleLock(lockPath)) continue;
      if (Date.now() >= deadline) {
        throw createSnapshotError('LEDGER_LOCK_TIMEOUT', `Timed out waiting for snapshot ledger lock: ${lockPath}`);
      }
      Atomics.wait(LEDGER_WAIT_ARRAY, 0, 0, 15);
    }
  }
  try {
    return fn();
  } finally {
    try { fs.closeSync(fd); } catch { /* ignore fd close failure */ }
    try { fs.rmSync(lockPath, { force: true }); } catch { /* ignore lock unlink failure */ }
  }
}

/**
 * Upsert or remove a ref record in `<commonDir>/wisle-snapshot-ledger.json`.
 * @param {string} commonDir
 * @param {string} refName
 * @param {Record<string, any> | null} record
 */
export function updateSnapshotLedger(commonDir, refName, record) {
  return withSnapshotLedgerLock(commonDir, () => {
    const ledgerPath = path.join(commonDir, LEDGER_FILENAME);
    const ledger = readSnapshotLedger(commonDir);
    if (record === null) delete ledger.records[refName];
    else ledger.records[refName] = record;
    atomicWriteSync(ledgerPath, JSON.stringify(ledger, null, 2), 0o600);
  });
}

/**
 * Compute `indexTreeSha` and `worktreeTreeSha` inside an isolated temp directory
 * without touching the repository's `.git/index` or `HEAD`, with `filter.*` disabled.
 * @param {string} repoCwd
 * @param {string} gitDir
 * @param {boolean} includeUntracked
 * @param {{ gitBin?: string, noFilterEnv?: NodeJS.ProcessEnv }} [options]
 * @returns {Promise<{ indexTreeSha: string, worktreeTreeSha: string }>}
 */
export async function computeIsolatedTrees(repoCwd, gitDir, includeUntracked, options = {}) {
  const gitBin = options.gitBin;
  const noFilterBase = options.noFilterEnv || await buildNoFilterEnv(repoCwd, {}, gitBin);
  return withTempDir('wisle-snap-tree-', async (tmpDir) => {
    const stageIdx = path.join(tmpDir, 'stage.index');
    const workIdx = path.join(tmpDir, 'work.index');
    const realIndex = path.join(gitDir, 'index');
    if (fs.existsSync(realIndex)) {
      fs.copyFileSync(realIndex, stageIdx);
      fs.copyFileSync(realIndex, workIdx);
    } else {
      await execGitHardened(repoCwd, ['read-tree', '--empty'], { env: { ...noFilterBase, GIT_INDEX_FILE: stageIdx }, gitBin });
      await execGitHardened(repoCwd, ['read-tree', '--empty'], { env: { ...noFilterBase, GIT_INDEX_FILE: workIdx }, gitBin });
    }
    const stageTreeRes = await execGitHardened(repoCwd, ['write-tree'], { env: { ...noFilterBase, GIT_INDEX_FILE: stageIdx }, gitBin });
    const addFlag = includeUntracked ? '-A' : '-u';
    await execGitHardened(repoCwd, ['add', addFlag], { env: { ...noFilterBase, GIT_INDEX_FILE: workIdx }, gitBin });
    const workTreeRes = await execGitHardened(repoCwd, ['write-tree'], { env: { ...noFilterBase, GIT_INDEX_FILE: workIdx }, gitBin });
    return {
      indexTreeSha: stageTreeRes.stdout.trim(),
      worktreeTreeSha: workTreeRes.stdout.trim(),
    };
  });
}
