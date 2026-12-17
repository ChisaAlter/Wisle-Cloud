/**
 * Handle-bound segment-by-segment authorization, Windows NTFS parent-directory
 * pin locking (`parentPinFd`), and TOCTOU-safe atomic commit helpers for
 * `vendor/dsh-shared/lib/workspace-access.mjs`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { samePath, stripSafeLocalExtendedPrefix, withinPath } from './path-guard.mjs';
import {
  checkNoGitAncestorInternal,
  inspectDescendantsSafe,
  inspectRawTargetSyntax,
  isV1WhaleHomeOverlapInternal,
  normalizeRelativeRulePath,
  overlapsSubtreeInternal,
  walkAuthorizedSegments,
} from './workspace-access-helpers.mjs';

const VALID_OPERATION_KINDS = Object.freeze(new Set(['read', 'write', 'delete', 'move']));

/** @param {string} code @param {string} reason @returns {{ ok: false, code: string, reason: string }} */
const deny = (code, reason) => ({ ok: false, code, reason });

/** @param {Set<string> | string[] | undefined} raw @returns {string[]} */
function normalizeProtectedPaths(raw) {
  if (!raw) return [];
  const entries = raw instanceof Set ? [...raw] : (Array.isArray(raw) ? raw : []);
  return entries.map((item) => normalizeRelativeRulePath(item)).filter(Boolean);
}

/** @param {unknown} rootCanonical @param {{ dshHome: string, extraForbiddenRoots: string[] }} boundary @param {any} fsOps @returns {{ ok: true, realRoot: string, resolvedLex: string } | { ok: false, code: string, reason: string }} */
function validateHandleRoot(rootCanonical, boundary, fsOps) {
  const rootSyntax = inspectRawTargetSyntax(rootCanonical);
  if (!rootSyntax.ok) return rootSyntax;
  if (!isAbsolute(rootSyntax.trimmed)) return deny('relative_path_denied', 'rootCanonical must be an absolute local path.');
  const resolvedLex = resolve(rootSyntax.trimmed);
  let rootStat;
  try { rootStat = fsOps.lstatSync(resolvedLex); } catch (/** @type {any} */ err) {
    return deny('workspace_not_found', `Cannot inspect root "${resolvedLex}": ${err?.message || 'not found'}`);
  }
  if (rootStat.isSymbolicLink()) return deny('symlink_or_junction_denied', `Authorization root cannot be a symlink or junction: "${resolvedLex}".`);
  if (!rootStat.isDirectory()) return deny('not_a_directory', `Authorization root is not a directory: "${resolvedLex}".`);
  let realRoot;
  try { realRoot = stripSafeLocalExtendedPrefix(fsOps.realpathNative(resolvedLex)); } catch (/** @type {any} */ err) {
    return deny('path_resolution_failed', `Cannot canonicalize root "${resolvedLex}": ${err?.message || 'error'}`);
  }
  if (boundary.dshHome && isV1WhaleHomeOverlapInternal(realRoot, boundary.dshHome)) {
    return deny('v1_whale_home_denied', 'Authorization root overlaps isolated v1 whale home ($DSH_HOME/data/whale/).');
  }
  for (const forbidden of boundary.extraForbiddenRoots) {
    if (overlapsSubtreeInternal(realRoot, forbidden)) {
      return deny('forbidden_root_overlap_denied', `Authorization root overlaps forbidden root "${forbidden}".`);
    }
  }
  return { ok: true, realRoot, resolvedLex };
}

/** @param {string} realRoot @param {string} resolvedLexRoot @param {string} rawTrimmed @returns {{ ok: true, segments: string[] } | { ok: false, code: string, reason: string }} */
function extractTargetSegments(realRoot, resolvedLexRoot, rawTrimmed) {
  const candidate = isAbsolute(rawTrimmed) ? resolve(rawTrimmed) : resolve(realRoot, rawTrimmed);
  let relRaw = '';
  if (withinPath(realRoot, candidate)) relRaw = relative(realRoot, candidate);
  else if (withinPath(resolvedLexRoot, candidate)) relRaw = relative(resolvedLexRoot, candidate);
  else return deny('outside_trusted_roots', `Target "${rawTrimmed}" escapes authorization root "${realRoot}".`);
  const relPosix = relRaw === '' ? '' : relRaw.replace(/\\/gu, '/').replace(/^\.\//u, '').replace(/\/+$/u, '');
  if (relPosix === '..' || relPosix.startsWith('../') || isAbsolute(relPosix)) {
    return deny('outside_trusted_roots', `Target "${rawTrimmed}" escapes authorization root "${realRoot}".`);
  }
  return { ok: true, segments: relPosix ? relPosix.split('/') : [] };
}

/** @param {string} filePath @param {fs.Stats} expectedStat @param {{ mode: string, allowMultipleHardLinks: boolean, inPlace: boolean }} opts @returns {{ ok: true, fd: number, fstat: fs.Stats } | { ok: false, code: string, reason: string }} */
function openVerifiedFileDescriptor(filePath, expectedStat, opts) {
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const openFlags = opts.mode === 'write' && opts.inPlace
    ? (fs.constants.O_RDWR | noFollow)
    : (fs.constants.O_RDONLY | noFollow);
  let fd;
  try { fd = fs.openSync(filePath, openFlags); } catch (/** @type {any} */ err) {
    return deny('handle_open_failed', `Failed to open verified handle "${filePath}": ${err?.message || 'error'}`);
  }
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) { fs.closeSync(fd); return deny('target_is_not_file', `Opened target is not a regular file: "${filePath}".`); }
    if (fstat.dev !== expectedStat.dev || fstat.ino !== expectedStat.ino) {
      fs.closeSync(fd); return deny('toctou_identity_mismatch', `File identity changed between check and open: "${filePath}".`);
    }
    if (opts.mode !== 'read' && !opts.allowMultipleHardLinks && fstat.nlink > 1) {
      fs.closeSync(fd); return deny('multiple_hardlinks_denied', `Opened file has multiple hard links (nlink=${fstat.nlink}): "${filePath}".`);
    }
    return { ok: true, fd, fstat };
  } catch (/** @type {any} */ err) {
    try { fs.closeSync(fd); } catch { /* Best-effort close on verify error. */ }
    return deny('handle_verify_failed', `Failed to verify handle "${filePath}": ${err?.message || 'error'}`);
  }
}

/** @param {string} pinPath @param {fs.Stats} expectedStat */
function safeUnlinkVerifiedPin(pinPath, expectedStat) {
  try {
    const cur = fs.lstatSync(pinPath);
    if (!cur.isSymbolicLink() && cur.dev === expectedStat.dev && cur.ino === expectedStat.ino) fs.unlinkSync(pinPath);
  } catch { /* Best-effort verified pin cleanup. */ }
}

/** @param {string} parentDir @param {string} candidatePath @param {number} openFlags @returns {{ pinFd: number, close: () => void } | null} */
function tryOpenSingleSiblingPin(parentDir, candidatePath, openFlags) {
  let st;
  try { st = fs.lstatSync(candidatePath); } catch { return null; }
  if (st.isSymbolicLink() || !st.isFile()) return null;
  let pinFd;
  try { pinFd = fs.openSync(candidatePath, openFlags); } catch { return null; }
  try {
    const fstat = fs.fstatSync(pinFd);
    if (fstat.isFile() && fstat.dev === st.dev && fstat.ino === st.ino) {
      let open = true;
      return {
        pinFd,
        close() { if (open) { open = false; try { fs.closeSync(pinFd); } catch { /* Already closed. */ } } },
      };
    }
  } catch { /* Fall through to close. */ }
  try { fs.closeSync(pinFd); } catch { /* Best-effort close. */ }
  return null;
}

/** @param {string} parentDir @param {string} targetPath @returns {{ pinFd: number, close: () => void } | null} */
function tryPinSiblingFile(parentDir, targetPath) {
  let entries;
  try { entries = fs.readdirSync(parentDir); } catch { return null; }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  for (const name of entries) {
    if (name.startsWith('.dsh-pin-') || name.startsWith('.dsh-atomic-')) continue;
    const candidate = join(parentDir, name);
    if (samePath(candidate, targetPath)) continue;
    const pin = tryOpenSingleSiblingPin(parentDir, candidate, openFlags);
    if (pin) return pin;
  }
  return null;
}

/** @param {string} parentDir @param {number} noFollow @returns {number | null} */
function tryOpenParentDirFd(parentDir, noFollow) {
  try {
    const lstatDir = fs.lstatSync(parentDir);
    if (lstatDir.isSymbolicLink() || !lstatDir.isDirectory()) return null;
    const openedDir = fs.openSync(parentDir, fs.constants.O_RDONLY | noFollow);
    const fstatDir = fs.fstatSync(openedDir);
    if (fstatDir.dev === lstatDir.dev && fstatDir.ino === lstatDir.ino) return openedDir;
    fs.closeSync(openedDir);
  } catch { /* Windows CRT returns EISDIR on directory open; post-pin re-verification guards it. */ }
  return null;
}

/** @param {string} parentDir @param {any} state @returns {{ ok: true, pin: { pinFd: number, close: () => void } } | { ok: false, code: string, reason: string }} */
function createTempPinFile(parentDir, state) {
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const dirFd = state.hasTargetFd() ? null : tryOpenParentDirFd(parentDir, noFollow);
  const pinPath = join(parentDir, `.dsh-pin-${process.pid}-${crypto.randomUUID()}`);
  let pinFd;
  try {
    pinFd = fs.openSync(pinPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR | noFollow, 0o600);
  } catch (/** @type {any} */ err) {
    if (dirFd !== null) { try { fs.closeSync(dirFd); } catch { /* Best-effort close. */ } }
    return deny('parent_pin_failed', `Failed to pin parent directory "${parentDir}": ${err?.message || 'error'}`);
  }
  try {
    const fstat = fs.fstatSync(pinFd);
    const lstat = fs.lstatSync(pinPath);
    const realPin = stripSafeLocalExtendedPrefix(state.fsOps.realpathNative(pinPath));
    if (lstat.isSymbolicLink() || fstat.dev !== lstat.dev || fstat.ino !== lstat.ino
      || !withinPath(state.realRoot, realPin) || !samePath(dirname(realPin), parentDir)) {
      try { fs.closeSync(pinFd); } catch { /* Best-effort close. */ }
      safeUnlinkVerifiedPin(pinPath, fstat);
      return deny('toctou_identity_mismatch', `Parent directory pin verification failed for "${parentDir}".`);
    }
    let open = true;
    return {
      ok: true,
      pin: {
        pinFd,
        close() {
          if (!open) return;
          open = false;
          try { fs.closeSync(pinFd); } catch { /* Already closed. */ }
          safeUnlinkVerifiedPin(pinPath, fstat);
        },
      },
    };
  } catch (/** @type {any} */ err) {
    try { fs.closeSync(pinFd); } catch { /* Best-effort close. */ }
    return deny('parent_pin_failed', `Failed to verify parent pin "${pinPath}": ${err?.message || 'error'}`);
  } finally {
    if (dirFd !== null) { try { fs.closeSync(dirFd); } catch { /* Best-effort close. */ } }
  }
}

/**
 * Acquire an open child file handle (`parentPinFd`) inside `parentDir` that pins `parentDir`
 * and every ancestor directory against concurrent NTFS `rename`/`rmdir` across temp-create and rename.
 * @param {string} parentDir
 * @param {string} targetPath
 * @param {any} state
 * @returns {{ ok: true, pin: { pinFd: number, close: () => void } } | { ok: false, code: string, reason: string }}
 */
function acquireParentPin(parentDir, targetPath, state) {
  const sibling = tryPinSiblingFile(parentDir, targetPath);
  /** @type {{ ok: true, pin: { pinFd: number, close: () => void } } | { ok: false, code: string, reason: string }} */
  const acquired = sibling ? { ok: true, pin: sibling } : createTempPinFile(parentDir, state);
  if (!acquired.ok) return acquired;
  const rewalk = walkAuthorizedSegments(state.realRoot, state.segments, state.policy, state.fsOps);
  if (!rewalk.ok || !samePath(dirname(rewalk.canonicalPath), parentDir)) {
    acquired.pin.close();
    return rewalk.ok
      ? deny('toctou_identity_mismatch', `Parent directory changed during pin acquisition: "${parentDir}".`)
      : rewalk;
  }
  if (state.noGitAncestor) {
    const gitCheck = checkNoGitAncestorInternal(parentDir, state.fsOps);
    if (!gitCheck.ok) { acquired.pin.close(); return gitCheck; }
  }
  return { ok: true, pin: acquired.pin };
}

/** @param {string} tmpPath @param {Buffer} buf */
function writeAndSyncExclusiveTemp(tmpPath, buf) {
  const createFlags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0);
  const tmpFd = fs.openSync(tmpPath, createFlags, 0o600);
  try { fs.writeFileSync(tmpFd, buf); fs.fsyncSync(tmpFd); } finally { fs.closeSync(tmpFd); }
}

/** @param {any} state @param {any} recheck */
function assertAnchorUnchanged(state, recheck) {
  if (!state.existed || !state.anchorStat || !recheck.stat) return;
  if (recheck.stat.dev !== state.anchorStat.dev || recheck.stat.ino !== state.anchorStat.ino) {
    throw Object.assign(new Error(`Target changed before commit: "${recheck.canonicalPath}".`), { code: 'toctou_identity_mismatch' });
  }
}

/** @param {any} state @returns {(content: string | Buffer) => { ok: true, canonicalPath: string, relPath: string, bytes: number }} */
function createAtomicCommitHelper(state) {
  /** @param {string | Buffer} content @returns {{ ok: true, canonicalPath: string, relPath: string, bytes: number }} */
  return function writeAtomicSync(content) {
    if (state.mode !== 'write') {
      throw Object.assign(new Error('writeAtomicSync is only available for mode="write" handles.'), { code: 'invalid_operation' });
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ''), 'utf8');
    /** @type {{ pinFd: number, close: () => void } | null} */
    let localPin = null;
    let tmpPath = '';
    let tmpCreated = false;
    try {
      const preWalk = walkAuthorizedSegments(state.realRoot, state.segments, { ...state.policy, createParents: true }, state.fsOps);
      if (!preWalk.ok) throw Object.assign(new Error(preWalk.reason), { code: preWalk.code });
      const parentDir = dirname(preWalk.canonicalPath);
      if (!state.hasParentPin()) {
        const pinned = acquireParentPin(parentDir, preWalk.canonicalPath, state);
        if (!pinned.ok) throw Object.assign(new Error(pinned.reason), { code: pinned.code });
        localPin = pinned.pin;
      }
      if (state.noGitAncestor) {
        const gitCheck = checkNoGitAncestorInternal(parentDir, state.fsOps);
        if (!gitCheck.ok) throw Object.assign(new Error(gitCheck.reason), { code: gitCheck.code });
      }
      state.testHooks?.beforeTmpCreate?.({ parentDir, canonicalPath: preWalk.canonicalPath });

      tmpPath = join(parentDir, `.dsh-atomic-${process.pid}-${crypto.randomUUID()}.tmp`);
      writeAndSyncExclusiveTemp(tmpPath, buf);
      tmpCreated = true;

      const recheck = walkAuthorizedSegments(state.realRoot, state.segments, state.policy, state.fsOps);
      if (!recheck.ok) throw Object.assign(new Error(recheck.reason), { code: recheck.code });
      assertAnchorUnchanged(state, recheck);
      // Close ONLY targetFd before rename while keeping parentPinFd OPEN across fs.renameSync!
      state.closeTargetFd();
      state.testHooks?.beforeRename?.({ parentDir, tmpPath, canonicalPath: recheck.canonicalPath });
      fs.renameSync(tmpPath, recheck.canonicalPath);
      tmpCreated = false;
      return { ok: true, canonicalPath: recheck.canonicalPath, relPath: recheck.relPath, bytes: buf.length };
    } finally {
      if (tmpCreated && tmpPath) { try { fs.unlinkSync(tmpPath); } catch { /* Best-effort temp cleanup. */ } }
      if (localPin) localPin.close();
      state.close();
    }
  };
}

/** @param {Record<string, any>} options */
function buildHandleFsOps(options) {
  const ov = options.fsOverrides ?? {};
  return {
    lstatSync: ov.lstatSync ?? fs.lstatSync,
    mkdirSync: ov.mkdirSync ?? fs.mkdirSync,
    readdirSync: ov.readdirSync ?? fs.readdirSync,
    realpathNative: ov.realpathNative ?? ((/** @type {string} */ p) => fs.realpathSync.native(p)),
  };
}

/** @param {any} walked @param {string} realRoot @param {any} policy @param {any} fsOps @param {{ dshHome: string, noGitAncestor: boolean }} ctx @returns {{ ok: true } | { ok: false, code: string, reason: string }} */
function checkPostWalkGuards(walked, realRoot, policy, fsOps, ctx) {
  if (ctx.dshHome && isV1WhaleHomeOverlapInternal(walked.canonicalPath, ctx.dshHome)) {
    return deny('v1_whale_home_denied', 'Target overlaps isolated v1 whale home ($DSH_HOME/data/whale/).');
  }
  if ((policy.mode === 'delete' || policy.mode === 'move') && walked.existed && walked.stat?.isDirectory()) {
    const descCheck = inspectDescendantsSafe(walked.canonicalPath, realRoot, policy, fsOps);
    if (!descCheck.ok) return descCheck;
  }
  if (ctx.noGitAncestor) {
    const dirForGit = walked.existed && walked.stat?.isDirectory() ? walked.canonicalPath : dirname(walked.canonicalPath);
    const gitCheck = checkNoGitAncestorInternal(dirForGit, fsOps);
    if (!gitCheck.ok) return gitCheck;
  }
  return { ok: true };
}

/** @param {any} walked @param {any} params @returns {{ ok: true, fd: number | null, canonicalPath: string, relPath: string, rootCanonical: string, existed: boolean, stat: fs.Stats | null, close: () => void, writeAtomicSync: (content: string | Buffer) => { ok: true, canonicalPath: string, relPath: string, bytes: number } } | { ok: false, code: string, reason: string }} */
function bindAndWrapHandle(walked, params) {
  /** @type {number | null} */
  let fd = null;
  /** @type {{ pinFd: number, close: () => void } | null} */
  let parentPin = null;
  let verifiedStat = walked.stat;
  if (params.policy.openFile && walked.existed && walked.stat?.isFile()) {
    const opened = openVerifiedFileDescriptor(walked.canonicalPath, walked.stat, {
      mode: params.policy.mode, allowMultipleHardLinks: params.policy.allowMultipleHardLinks, inPlace: params.inPlace,
    });
    if (!opened.ok) return opened;
    fd = opened.fd;
    verifiedStat = opened.fstat;
  }
  const closeTargetFd = () => {
    if (fd === null) return;
    const toClose = fd;
    fd = null;
    try { fs.closeSync(toClose); } catch { /* Already closed. */ }
  };
  const close = () => {
    closeTargetFd();
    if (parentPin) { const pin = parentPin; parentPin = null; pin.close(); }
  };
  const state = {
    mode: params.policy.mode, realRoot: params.realRoot, segments: params.segments, policy: params.policy,
    fsOps: params.fsOps, existed: walked.existed, anchorStat: verifiedStat, noGitAncestor: params.noGitAncestor,
    testHooks: params.testHooks ?? null, hasTargetFd: () => fd !== null, hasParentPin: () => parentPin !== null,
    closeTargetFd, close,
  };
  if (params.policy.mode === 'write' && params.policy.openFile && fs.existsSync(dirname(walked.canonicalPath))) {
    const pinned = acquireParentPin(dirname(walked.canonicalPath), walked.canonicalPath, state);
    if (!pinned.ok) { closeTargetFd(); return pinned; }
    parentPin = pinned.pin;
  }
  return {
    ok: true, fd, canonicalPath: walked.canonicalPath, relPath: walked.relPath,
    rootCanonical: params.realRoot, existed: walked.existed, stat: verifiedStat,
    close, writeAtomicSync: createAtomicCommitHelper(state),
  };
}

/**
 * Handle-bound segment-by-segment path authorization & opener (Windows 8.3 expansion,
 * pre-fold syntax rejection, symlink/junction/mount-point & multi-hardlink denial, descendant scan
 * for move/delete, v1 whale home exclusion, optional `noGitAncestor`, NTFS parent-directory
 * `parentPinFd` locking, and TOCTOU-safe commit).
 * @param {string} rootCanonical
 * @param {string} rawTarget
 * @param {Record<string, any>} [options]
 * @returns {{ ok: true, fd: number | null, canonicalPath: string, relPath: string, rootCanonical: string, existed: boolean, stat: fs.Stats | null, close: () => void, writeAtomicSync: (content: string | Buffer) => { ok: true, canonicalPath: string, relPath: string, bytes: number } } | { ok: false, code: string, reason: string }}
 */
export function openAuthorizedPathHandleInternal(rootCanonical, rawTarget, options = {}) {
  const mode = options.mode ?? 'read';
  if (!VALID_OPERATION_KINDS.has(mode)) return deny('invalid_operation', `Unsupported mode: ${String(mode)}`);
  const targetSyntax = inspectRawTargetSyntax(rawTarget);
  if (!targetSyntax.ok) return targetSyntax;

  const fsOps = buildHandleFsOps(options);
  const dshHome = typeof options.dshHome === 'string' ? options.dshHome.trim() : '';
  const extraForbiddenRoots = Array.isArray(options.extraForbiddenRoots) ? options.extraForbiddenRoots : [];
  const rootCheck = validateHandleRoot(rootCanonical, { dshHome, extraForbiddenRoots }, fsOps);
  if (!rootCheck.ok) return rootCheck;

  const segCheck = extractTargetSegments(rootCheck.realRoot, rootCheck.resolvedLex, targetSyntax.trimmed);
  if (!segCheck.ok) return segCheck;
  if (mode !== 'read' && segCheck.segments.length === 0) {
    return deny('root_modification_denied', `Cannot mutate authorization root directly: "${rootCheck.realRoot}".`);
  }

  const policy = {
    mode,
    createParents: options.createParents === true,
    openFile: options.openFile !== false,
    allowGitRepo: options.allowGitRepo === true,
    allowMultipleHardLinks: options.allowMultipleHardLinks === true,
    isManagedRelPath: typeof options.isManagedRelPath === 'function' ? options.isManagedRelPath : null,
    protectedPaths: normalizeProtectedPaths(options.protectedRelPaths),
  };
  const walked = walkAuthorizedSegments(rootCheck.realRoot, segCheck.segments, policy, fsOps);
  if (!walked.ok) return walked;
  const noGitAncestor = options.noGitAncestor === true;
  const postCheck = checkPostWalkGuards(walked, rootCheck.realRoot, policy, fsOps, { dshHome, noGitAncestor });
  if (!postCheck.ok) return postCheck;
  return bindAndWrapHandle(walked, {
    realRoot: rootCheck.realRoot, segments: segCheck.segments, policy, fsOps, noGitAncestor,
    inPlace: options.inPlace === true, testHooks: options._testHooks ?? null,
  });
}
