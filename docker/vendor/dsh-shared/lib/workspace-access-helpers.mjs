/**
 * Internal path-syntax, boundary-anchor, and rule-matching helpers for
 * `vendor/dsh-shared/lib/workspace-access.mjs` (encapsulated behind package exports).
 */
import fs from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, parse, relative, resolve } from 'node:path';
import {
  canonicalExistingPath,
  samePath,
  stripSafeLocalExtendedPrefix,
  withinPath,
} from './path-guard.mjs';

const EXTENDED_OR_DEVICE_RE = /^(?:[\\/]{2}[?.](?:[\\/]|$)|[\\/]\?\?(?:[\\/]|$))/u;
const UNC_PREFIX_RE = /^(?:\\\\|\/\/)/u;
const DRIVE_PREFIX_RE = /^[A-Za-z]:/u;
const VALID_DRIVE_ABS_RE = /^[A-Za-z]:[\\/]/u;
const WINDOWS_RESERVED_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const MAX_DESCENDANT_SCAN_ENTRIES = 10_000;

/**
 * Inspect a raw path BEFORE path folding (`path.resolve`) for syntax-level attacks:
 * control chars, extended/device prefixes (`\\?\`, `\\.\`, `\??\`), unauthorized UNC,
 * NTFS ADS (`:` outside a legal `X:\` drive prefix), drive-relative paths (`C:foo`),
 * trailing dot/space on any segment, and Windows reserved device names (`CON/PRN/AUX/NUL/COM1-9/LPT1-9`).
 * @param {unknown} rawPath
 * @returns {{ ok: true, trimmed: string } | { ok: false, code: string, reason: string }}
 */
export function inspectRawTargetSyntax(rawPath) {
  if (typeof rawPath !== 'string') {
    return { ok: false, code: 'invalid_path', reason: 'Target path must be a non-empty string.' };
  }
  if (/[\0\r\n]/u.test(rawPath)) {
    return { ok: false, code: 'unsafe_path_syntax', reason: 'Path contains illegal control characters.' };
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return { ok: false, code: 'invalid_path', reason: 'Target path must not be empty.' };
  }
  const unpaddedEnd = rawPath.trimStart();
  if (EXTENDED_OR_DEVICE_RE.test(unpaddedEnd)) {
    return { ok: false, code: 'extended_or_device_path_denied', reason: `Extended or device path prefix is denied: ${trimmed}` };
  }
  if (UNC_PREFIX_RE.test(unpaddedEnd)) {
    return { ok: false, code: 'unauthorized_unc_denied', reason: `Unauthorized UNC path is denied: ${trimmed}` };
  }
  const segCheck = inspectRawPathSegments(unpaddedEnd);
  if (!segCheck.ok) return segCheck;
  return { ok: true, trimmed };
}

/**
 * Validate drive prefix, NTFS ADS colons, trailing dots/spaces, and Windows reserved
 * device names across every raw segment before folding.
 * @param {string} trimmed
 * @returns {{ ok: true, trimmed: string } | { ok: false, code: string, reason: string }}
 */
function inspectRawPathSegments(trimmed) {
  let remainder = trimmed;
  if (DRIVE_PREFIX_RE.test(trimmed)) {
    if (!VALID_DRIVE_ABS_RE.test(trimmed)) {
      return { ok: false, code: 'drive_relative_path_denied', reason: `Drive-relative path is denied: ${trimmed}` };
    }
    remainder = trimmed.slice(2);
  }
  if (remainder.includes(':')) {
    return { ok: false, code: 'ntfs_ads_denied', reason: `NTFS alternate data stream or colon syntax is denied: ${trimmed}` };
  }
  const rawSegments = remainder.split(/[\\/]+/);
  for (const segment of rawSegments) {
    if (!segment) continue;
    const check = inspectSingleSegment(segment, trimmed);
    if (!check.ok) return check;
  }
  return { ok: true, trimmed };
}

/**
 * @param {string} segment
 * @param {string} fullPath
 * @returns {{ ok: true } | { ok: false, code: string, reason: string }}
 */
function inspectSingleSegment(segment, fullPath) {
  if (segment !== '.' && segment !== '..' && /[. ]$/u.test(segment)) {
    return {
      ok: false,
      code: 'trailing_dot_or_space_denied',
      reason: `Path segment with trailing dot or space is denied: ${fullPath}`,
    };
  }
  const stem = segment.split('.')[0].trimEnd();
  if (stem && WINDOWS_RESERVED_DEVICE_RE.test(stem)) {
    return {
      ok: false,
      code: 'windows_reserved_device_name_denied',
      reason: `Windows reserved device name "${segment}" is denied: ${fullPath}`,
    };
  }
  return { ok: true };
}

/**
 * Normalize a relative allowlist/protected path rule into POSIX form.
 * Rejects empty, absolute, traversal, `.git`, ADS, UNC, trailing dot/space,
 * and Windows reserved device names.
 * @param {unknown} entry
 * @returns {string}
 */
export function normalizeRelativeRulePath(entry) {
  if (typeof entry !== 'string') return '';
  const trimmed = entry.trim();
  if (!trimmed) return '';
  const syntax = inspectRawTargetSyntax(trimmed);
  if (!syntax.ok) return '';
  if (isAbsolute(trimmed) || DRIVE_PREFIX_RE.test(trimmed)) return '';
  const posix = trimmed.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
  if (!posix || posix === '.' || posix === '..') return '';
  const parts = posix.split('/');
  if (parts.some((part) => !part || part === '.' || part === '..' || part.toLowerCase() === '.git')) {
    return '';
  }
  return posix;
}

/**
 * Test whether a normalized POSIX relative path matches any normalized prefix/file rule.
 * @param {string} relPosix
 * @param {string[]} rules
 * @returns {boolean}
 */
export function matchesRelPathRules(relPosix, rules) {
  if (!Array.isArray(rules) || rules.length === 0) return false;
  const target = process.platform === 'win32' ? relPosix.toLowerCase() : relPosix;
  for (const raw of rules) {
    const rule = normalizeRelativeRulePath(raw);
    if (!rule) continue;
    const normRule = process.platform === 'win32' ? rule.toLowerCase() : rule;
    if (target === normRule || target.startsWith(`${normRule}/`)) return true;
  }
  return false;
}

/**
 * Best-effort canonicalization of an existing or non-existing anchor directory.
 * @param {unknown} candidate
 * @returns {string}
 */
export function tryCanonicalAnchor(candidate) {
  if (typeof candidate !== 'string' || !candidate.trim()) return '';
  try {
    return stripSafeLocalExtendedPrefix(canonicalExistingPath(candidate.trim()));
  } catch {
    try {
      return stripSafeLocalExtendedPrefix(resolve(candidate.trim()));
    } catch {
      return '';
    }
  }
}

/**
 * Strictly canonicalize an existing directory via `realpathSync.native`.
 * @param {string} candidate
 * @returns {string}
 */
export function realpathNativeLocal(candidate) {
  return stripSafeLocalExtendedPrefix(fs.realpathSync.native(resolve(candidate)));
}

/**
 * Collect OS-appropriate system, credential, and runtime anchor directories for
 * workspace boundary checks.
 * @param {string} dshHome
 * @param {string[]} extraForbiddenRoots
 */
export function collectBoundaryAnchors(dshHome, extraForbiddenRoots) {
  const home = homedir();
  const canonicalHome = tryCanonicalAnchor(home);
  const canonicalTmp = tryCanonicalAnchor(tmpdir());
  const canonicalDshHome = tryCanonicalAnchor(dshHome);
  const canonicalV1WhaleHome = canonicalDshHome
    ? tryCanonicalAnchor(join(canonicalDshHome, 'data', 'whale'))
    : '';
  const canonicalDshParent = canonicalDshHome ? tryCanonicalAnchor(dirname(canonicalDshHome)) : '';
  const subtreeCandidates = collectPlatformSensitivePaths(home);

  for (const key of ['XDG_CONFIG_HOME', 'XDG_DATA_HOME']) {
    if (typeof process.env[key] === 'string' && process.env[key].trim()) {
      subtreeCandidates.push(process.env[key]);
    }
  }

  /** @type {string[]} */
  const subtreeAnchors = [];
  for (const candidate of subtreeCandidates) {
    const resolved = tryCanonicalAnchor(candidate);
    if (resolved) subtreeAnchors.push(resolved);
  }
  /** @type {string[]} */
  const extraAnchors = [];
  for (const root of extraForbiddenRoots) {
    const resolved = tryCanonicalAnchor(root);
    if (resolved) extraAnchors.push(resolved);
  }

  const canonicalLocalAppData = process.platform === 'win32'
    ? tryCanonicalAnchor(process.env.LOCALAPPDATA || '')
    : '';
  const canonicalVar = process.platform !== 'win32' ? tryCanonicalAnchor('/var') : '';

  return {
    canonicalHome,
    canonicalTmp,
    canonicalDshHome,
    canonicalV1WhaleHome,
    canonicalDshParent,
    canonicalLocalAppData,
    canonicalVar,
    subtreeAnchors,
    extraAnchors,
  };
}

/** @param {string} home */
function collectPlatformSensitivePaths(home) {
  /** @type {string[]} */
  const paths = [];
  if (home) {
    paths.push(
      join(home, '.ssh'),
      join(home, '.gnupg'),
      join(home, '.aws'),
      join(home, '.kube'),
      join(home, '.docker'),
      join(home, '.config'),
    );
    if (process.platform === 'darwin') {
      paths.push(join(home, 'Library'), join(home, 'Library', 'Application Support'));
    }
  }
  if (process.platform === 'win32') {
    for (const key of ['APPDATA', 'WINDIR', 'SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramFiles(X86)', 'ProgramData']) {
      if (typeof process.env[key] === 'string' && process.env[key].trim()) {
        paths.push(process.env[key]);
      }
    }
    const sysDrive = `${process.env.SystemDrive || 'C:'}\\`;
    paths.push(
      join(sysDrive, 'Windows'),
      join(sysDrive, 'Program Files'),
      join(sysDrive, 'Program Files (x86)'),
      join(sysDrive, 'ProgramData'),
      join(sysDrive, 'Users', 'Default'),
      join(sysDrive, 'Recovery'),
      join(sysDrive, 'System Volume Information'),
    );
  } else if (process.platform === 'darwin') {
    paths.push('/System', '/Library', '/Applications', '/etc', '/private/etc', '/usr', '/bin', '/sbin');
  } else {
    paths.push('/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/boot', '/proc', '/sys', '/dev', '/root', '/run');
  }
  return paths;
}

/**
 * Bidirectional subtree overlap test: returns true when `a` contains `b` OR `b` contains `a`.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function overlapsSubtreeInternal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a.trim() || !b.trim()) return false;
  let normA;
  let normB;
  try {
    normA = stripSafeLocalExtendedPrefix(a.trim());
    normB = stripSafeLocalExtendedPrefix(b.trim());
  } catch {
    return false;
  }
  return withinPath(normA, normB) || withinPath(normB, normA);
}

/**
 * Check system/credential/extra subtree overlaps for a canonical workspace path.
 * @param {string} canonical
 * @param {ReturnType<typeof collectBoundaryAnchors>} anchors
 * @param {boolean} isStrictlyInsideTmp
 * @returns {{ ok: true } | { ok: false, code: string, reason: string }}
 */
function checkSystemAndExtraAnchors(canonical, anchors, isStrictlyInsideTmp) {
  if (anchors.canonicalLocalAppData && !isStrictlyInsideTmp && overlapsSubtreeInternal(anchors.canonicalLocalAppData, canonical)) {
    return { ok: false, code: 'system_dir_overlap_denied', reason: 'Workspace overlaps LOCALAPPDATA system directory.' };
  }
  if (anchors.canonicalVar && !isStrictlyInsideTmp && overlapsSubtreeInternal(anchors.canonicalVar, canonical)) {
    return { ok: false, code: 'system_dir_overlap_denied', reason: 'Workspace overlaps /var system directory.' };
  }
  if (anchors.subtreeAnchors.some((anchor) => overlapsSubtreeInternal(anchor, canonical))) {
    return { ok: false, code: 'system_dir_overlap_denied', reason: 'Workspace overlaps a sensitive system or credential directory.' };
  }
  if (anchors.extraAnchors.some((anchor) => overlapsSubtreeInternal(anchor, canonical))) {
    return { ok: false, code: 'forbidden_root_overlap_denied', reason: 'Workspace overlaps a forbidden root directory.' };
  }
  return { ok: true };
}

/**
 * Check whether `canonical` overlaps any high-risk system, home, DSH_HOME, or caller-forbidden root.
 * @param {string} canonical
 * @param {ReturnType<typeof collectBoundaryAnchors>} anchors
 * @returns {{ ok: true } | { ok: false, code: string, reason: string }}
 */
export function checkHighRiskBoundary(canonical, anchors) {
  const isStrictlyInsideTmp = Boolean(
    anchors.canonicalTmp
    && withinPath(anchors.canonicalTmp, canonical)
    && !samePath(anchors.canonicalTmp, canonical),
  );
  if (anchors.canonicalTmp && (samePath(anchors.canonicalTmp, canonical) || withinPath(canonical, anchors.canonicalTmp))) {
    return { ok: false, code: 'tmp_root_denied', reason: 'System temp root or its ancestor cannot be used as a workspace.' };
  }
  if (anchors.canonicalHome && withinPath(canonical, anchors.canonicalHome)) {
    return { ok: false, code: 'home_root_denied', reason: 'User home directory or its ancestor cannot be used as a workspace.' };
  }
  if (anchors.canonicalV1WhaleHome && overlapsSubtreeInternal(anchors.canonicalV1WhaleHome, canonical)) {
    return { ok: false, code: 'v1_whale_home_denied', reason: 'Workspace overlaps v1 whale assistant home ($DSH_HOME/data/whale/).' };
  }
  if (anchors.canonicalDshHome && overlapsSubtreeInternal(anchors.canonicalDshHome, canonical)) {
    return { ok: false, code: 'dsh_home_overlap_denied', reason: 'Workspace overlaps $DSH_HOME data directory.' };
  }
  if (anchors.canonicalDshParent && withinPath(canonical, anchors.canonicalDshParent)) {
    return { ok: false, code: 'dsh_home_parent_denied', reason: 'Workspace cannot be an ancestor of $DSH_HOME.' };
  }
  return checkSystemAndExtraAnchors(canonical, anchors, isStrictlyInsideTmp);
}

/**
 * Resolve the v1 desktop pet home anchor (`$DSH_HOME/data/whale`) for hard isolation.
 * @param {unknown} dshHome
 * @returns {string}
 */
export function resolveV1WhaleHomeAnchor(dshHome) {
  if (typeof dshHome !== 'string' || !dshHome.trim()) return '';
  const base = tryCanonicalAnchor(dshHome);
  return base ? tryCanonicalAnchor(join(base, 'data', 'whale')) : '';
}

/**
 * Return true when `candidatePath` overlaps `$DSH_HOME/data/whale/` (v1 whale home).
 * @param {string} candidatePath
 * @param {unknown} dshHome
 * @returns {boolean}
 */
export function isV1WhaleHomeOverlapInternal(candidatePath, dshHome) {
  const whaleAnchor = resolveV1WhaleHomeAnchor(dshHome);
  if (!whaleAnchor) return false;
  return overlapsSubtreeInternal(candidatePath, whaleAnchor);
}

/**
 * Safely lstat a path; returns `{ exists: false }` on ENOENT/ENOTDIR, or `{ error }` on other failures.
 * @param {string} targetPath
 * @param {{ lstatSync: typeof fs.lstatSync }} fsOps
 */
function safeLstat(targetPath, fsOps) {
  try {
    return { exists: true, stat: fsOps.lstatSync(targetPath), error: null };
  } catch (/** @type {any} */ err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      return { exists: false, stat: null, error: null };
    }
    return { exists: false, stat: null, error: err };
  }
}

/**
 * Detect whether a directory itself is a bare Git repository (`HEAD` file + `objects/` + `refs/`).
 * @param {string} dirPath
 * @param {{ lstatSync: typeof fs.lstatSync }} fsOps
 * @returns {{ ok: true } | { ok: false, code: string, reason: string, ancestor?: string }}
 */
function checkBareGitMarkers(dirPath, fsOps) {
  const head = safeLstat(join(dirPath, 'HEAD'), fsOps);
  if (head.error) {
    return { ok: false, code: 'git_ancestor_check_failed', reason: `Cannot inspect HEAD in ${dirPath}: ${head.error.message}` };
  }
  if (!head.exists || (!head.stat?.isFile() && !head.stat?.isSymbolicLink())) return { ok: true };

  const objects = safeLstat(join(dirPath, 'objects'), fsOps);
  if (objects.error) {
    return { ok: false, code: 'git_ancestor_check_failed', reason: `Cannot inspect objects/ in ${dirPath}: ${objects.error.message}` };
  }
  if (!objects.exists || !objects.stat?.isDirectory()) return { ok: true };

  const refs = safeLstat(join(dirPath, 'refs'), fsOps);
  if (refs.error) {
    return { ok: false, code: 'git_ancestor_check_failed', reason: `Cannot inspect refs/ in ${dirPath}: ${refs.error.message}` };
  }
  if (!refs.exists || !refs.stat?.isDirectory()) return { ok: true };

  return {
    ok: false,
    code: 'git_bare_repo_denied',
    reason: `Directory resides inside a bare Git repository at "${dirPath}".`,
    ancestor: dirPath,
  };
}

/**
 * Walk every ancestor directory from `startDir` up to the volume root (inclusive),
 * rejecting any `.git` directory/worktree file/symlink or bare repository (`HEAD` + `objects/` + `refs/`).
 * @param {string} startDir
 * @param {{ lstatSync: typeof fs.lstatSync }} fsOps
 * @returns {{ ok: true } | { ok: false, code: string, reason: string, ancestor?: string, marker?: string }}
 */
function walkUpwardNoGit(startDir, fsOps) {
  let cursor = startDir;
  const volRoot = parse(cursor).root;
  for (let depth = 0; depth < 256; depth += 1) {
    const dotGit = join(cursor, '.git');
    const gitProbe = safeLstat(dotGit, fsOps);
    if (gitProbe.error) {
      return {
        ok: false,
        code: 'git_ancestor_check_failed',
        reason: `Failed to inspect ancestor "${cursor}" for .git: ${gitProbe.error.message}`,
        ancestor: cursor,
      };
    }
    if (gitProbe.exists) {
      return {
        ok: false,
        code: 'git_ancestor_denied',
        reason: `Target directory has Git metadata ancestor "${dotGit}".`,
        ancestor: cursor,
        marker: dotGit,
      };
    }
    const bareCheck = checkBareGitMarkers(cursor, fsOps);
    if (!bareCheck.ok) return bareCheck;

    const parent = dirname(cursor);
    if (parent === cursor || (volRoot && samePath(cursor, volRoot))) {
      return { ok: true };
    }
    cursor = parent;
  }
  return {
    ok: false,
    code: 'git_ancestor_check_failed',
    reason: `Exceeded maximum ancestor depth while checking "${startDir}".`,
  };
}

/**
 * Check that `dirPath` and EVERY ancestor up to the volume root contain no `.git`
 * directory/file and no bare Git repository (`HEAD` + `objects/` + `refs/`).
 * @param {unknown} dirPath
 * @param {{ lstatSync?: typeof fs.lstatSync }} [fsOverrides]
 * @returns {{ ok: true, canonicalPath: string } | { ok: false, code: string, reason: string, ancestor?: string, marker?: string }}
 */
export function checkNoGitAncestorInternal(dirPath, fsOverrides = {}) {
  const syntax = inspectRawTargetSyntax(dirPath);
  if (!syntax.ok) return syntax;

  const fsOps = { lstatSync: fsOverrides.lstatSync ?? fs.lstatSync };
  const lexicalDir = resolve(syntax.trimmed);
  let canonicalDir;
  try {
    canonicalDir = stripSafeLocalExtendedPrefix(canonicalExistingPath(lexicalDir));
  } catch (/** @type {any} */ err) {
    const code = err?.code === 'DANGLING_SYMLINK' ? 'dangling_symlink_denied' : 'path_resolution_failed';
    return { ok: false, code, reason: `Cannot resolve directory "${syntax.trimmed}": ${err?.message || 'invalid path'}` };
  }

  const canonicalCheck = walkUpwardNoGit(canonicalDir, fsOps);
  if (!canonicalCheck.ok) return canonicalCheck;
  if (!samePath(lexicalDir, canonicalDir)) {
    const lexicalCheck = walkUpwardNoGit(lexicalDir, fsOps);
    if (!lexicalCheck.ok) return lexicalCheck;
  }
  return { ok: true, canonicalPath: canonicalDir };
}

/**
 * Evaluate segment policy (`.git`, managed files, protected relPaths) for a resolved POSIX relative path.
 * @param {string} relPosix
 * @param {string} segmentName
 * @param {{ mode: string, allowGitRepo: boolean, isManagedRelPath: ((rel: string) => boolean) | null, protectedPaths: string[] }} policy
 * @returns {{ ok: true } | { ok: false, code: string, reason: string }}
 */
export function checkResolvedRelPolicy(relPosix, segmentName, policy) {
  if (!policy.allowGitRepo && segmentName.toLowerCase() === '.git') {
    return { ok: false, code: 'git_metadata_denied', reason: `Accessing .git metadata is denied: "${relPosix}".` };
  }
  if (policy.mode === 'read') return { ok: true };
  if (policy.isManagedRelPath && policy.isManagedRelPath(relPosix)) {
    return { ok: false, code: 'managed_path_denied', reason: `Target "${relPosix}" is a host-managed path and cannot be modified.` };
  }
  if (policy.protectedPaths.length > 0 && matchesRelPathRules(relPosix, policy.protectedPaths)) {
    return { ok: false, code: 'protected_path_denied', reason: `Target "${relPosix}" is protected from modification.` };
  }
  return { ok: true };
}

/**
 * Recursively verify every descendant of an existing directory before `move` or `delete`,
 * preventing directory-rename or recursive-delete bypasses over managed files, symlinks/junctions, or hardlinks.
 * @param {string} dirPath
 * @param {string} realRoot
 * @param {{ mode: string, allowGitRepo: boolean, allowMultipleHardLinks: boolean, isManagedRelPath: ((rel: string) => boolean) | null, protectedPaths: string[] }} policy
 * @param {{ lstatSync: typeof fs.lstatSync, readdirSync: typeof fs.readdirSync, realpathNative: (p: string) => string }} fsOps
 * @returns {{ ok: true } | { ok: false, code: string, reason: string }}
 */
export function inspectDescendantsSafe(dirPath, realRoot, policy, fsOps) {
  /** @type {string[]} */
  const queue = [dirPath];
  let visited = 0;

  while (queue.length > 0) {
    const current = /** @type {string} */ (queue.shift());
    let names;
    try {
      names = fsOps.readdirSync(current);
    } catch (/** @type {any} */ err) {
      return { ok: false, code: 'descendant_scan_failed', reason: `Failed to scan directory "${current}": ${err?.message || 'error'}` };
    }
    for (const name of names) {
      visited += 1;
      if (visited > MAX_DESCENDANT_SCAN_ENTRIES) {
        return { ok: false, code: 'descendant_scan_limit_exceeded', reason: `Directory exceeds safe descendant inspection cap (${MAX_DESCENDANT_SCAN_ENTRIES}).` };
      }
      const entryPath = join(current, name);
      const verdict = inspectSingleDescendant(entryPath, current, realRoot, policy, fsOps);
      if (!verdict.ok) return verdict;
      if (verdict.isDirectory && verdict.realEntry) queue.push(verdict.realEntry);
    }
  }
  return { ok: true };
}

/**
 * @param {string} entryPath
 * @param {string} parentDir
 * @param {string} realRoot
 * @param {{ mode: string, allowGitRepo: boolean, allowMultipleHardLinks: boolean, isManagedRelPath: ((rel: string) => boolean) | null, protectedPaths: string[] }} policy
 * @param {{ lstatSync: typeof fs.lstatSync, realpathNative: (p: string) => string }} fsOps
 * @returns {{ ok: true, isDirectory: boolean, realEntry: string } | { ok: false, code: string, reason: string }}
 */
function inspectSingleDescendant(entryPath, parentDir, realRoot, policy, fsOps) {
  const probe = safeLstat(entryPath, fsOps);
  if (probe.error || !probe.exists || !probe.stat) {
    return { ok: false, code: 'descendant_scan_failed', reason: `Cannot inspect descendant "${entryPath}".` };
  }
  if (probe.stat.isSymbolicLink()) {
    return { ok: false, code: 'symlink_or_junction_denied', reason: `Descendant symlink or junction is denied: "${entryPath}".` };
  }
  let realEntry;
  try {
    realEntry = stripSafeLocalExtendedPrefix(fsOps.realpathNative(entryPath));
  } catch (/** @type {any} */ err) {
    return { ok: false, code: 'path_resolution_failed', reason: `Cannot resolve descendant "${entryPath}": ${err?.message || 'error'}` };
  }
  if (!withinPath(realRoot, realEntry) || !samePath(dirname(realEntry), parentDir)) {
    return { ok: false, code: 'symlink_or_junction_denied', reason: `Descendant escapes parent boundary (mount/junction): "${entryPath}".` };
  }
  const relPosix = relative(realRoot, realEntry).replace(/\\/gu, '/');
  const polCheck = checkResolvedRelPolicy(relPosix, basename(realEntry), policy);
  if (!polCheck.ok) return polCheck;
  if (probe.stat.isFile() && !policy.allowMultipleHardLinks && probe.stat.nlink > 1) {
    return { ok: false, code: 'multiple_hardlinks_denied', reason: `Descendant "${relPosix}" has multiple hard links (nlink=${probe.stat.nlink}).` };
  }
  return { ok: true, isDirectory: probe.stat.isDirectory(), realEntry };
}

/**
 * Walk every path segment starting at `realRoot` with `lstatSync` + `realpathSync.native`
 * (expanding Windows 8.3 short names to true long names) while rejecting symlinks, junctions,
 * mount points, multi-hardlink mutation targets, and managed/protected segments.
 * @param {string} realRoot
 * @param {string[]} segments
 * @param {{ mode: string, createParents: boolean, openFile: boolean, allowGitRepo: boolean, allowMultipleHardLinks: boolean, isManagedRelPath: ((rel: string) => boolean) | null, protectedPaths: string[] }} policy
 * @param {{ lstatSync: typeof fs.lstatSync, mkdirSync: typeof fs.mkdirSync, realpathNative: (p: string) => string }} fsOps
 * @returns {{ ok: true, canonicalPath: string, relPath: string, existed: boolean, stat: fs.Stats | null } | { ok: false, code: string, reason: string }}
 */
export function walkAuthorizedSegments(realRoot, segments, policy, fsOps) {
  let cursor = realRoot;
  /** @type {string[]} */
  const resolvedSegments = [];
  let missingFromHere = false;
  /** @type {fs.Stats | null} */
  let lastStat = null;
  let existed = true;

  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    const isLast = i === segments.length - 1;
    if (!seg || seg === '.' || seg === '..') {
      return { ok: false, code: 'unsafe_path_syntax', reason: `Illegal path segment "${seg}".` };
    }
    const nextPath = join(cursor, seg);
    /** @type {{ ok: true, cursor: string, missingFromHere: boolean, existed: boolean, stat: fs.Stats | null } | { ok: false, code: string, reason: string }} */
    const step = missingFromHere
      ? advanceMissingSegment({ cursor, nextPath, seg, isLast, realRoot, resolvedSegments, policy, fsOps })
      : advanceExistingOrMissingSegment({ cursor, nextPath, seg, isLast, realRoot, resolvedSegments, policy, fsOps });
    if (!step.ok) return step;
    cursor = step.cursor;
    missingFromHere = step.missingFromHere;
    existed = step.existed;
    if (isLast) lastStat = step.stat;
  }

  return {
    ok: true,
    canonicalPath: cursor,
    relPath: resolvedSegments.join('/'),
    existed,
    stat: lastStat,
  };
}

/**
 * @param {any} ctx
 * @returns {{ ok: true, cursor: string, missingFromHere: boolean, existed: boolean, stat: fs.Stats | null } | { ok: false, code: string, reason: string }}
 */
function advanceMissingSegment(ctx) {
  const { cursor, nextPath, seg, isLast, realRoot, resolvedSegments, policy, fsOps } = ctx;
  const relCandidate = [...resolvedSegments, seg].join('/');
  const polCheck = checkResolvedRelPolicy(relCandidate, seg, policy);
  if (!polCheck.ok) return polCheck;

  if (policy.mode === 'write' && !isLast && policy.createParents) {
    return createAndVerifyIntermediateDir({ cursor, nextPath, realRoot, resolvedSegments, policy, fsOps });
  }
  resolvedSegments.push(seg);
  return { ok: true, cursor: nextPath, missingFromHere: true, existed: false, stat: null };
}

/**
 * @param {any} ctx
 * @returns {{ ok: true, cursor: string, missingFromHere: boolean, existed: boolean, stat: fs.Stats | null } | { ok: false, code: string, reason: string }}
 */
function createAndVerifyIntermediateDir(ctx) {
  const { cursor, nextPath, realRoot, resolvedSegments, policy, fsOps } = ctx;
  try {
    fsOps.mkdirSync(nextPath);
  } catch (/** @type {any} */ err) {
    if (err?.code !== 'EEXIST') {
      return { ok: false, code: 'parent_create_failed', reason: `Failed to create parent directory "${nextPath}": ${err?.message || 'error'}` };
    }
  }
  const probe = safeLstat(nextPath, fsOps);
  if (probe.error || !probe.exists || !probe.stat) {
    return { ok: false, code: 'parent_create_failed', reason: `Cannot verify created parent "${nextPath}".` };
  }
  if (probe.stat.isSymbolicLink() || !probe.stat.isDirectory()) {
    return { ok: false, code: 'symlink_or_junction_denied', reason: `Created parent is not a real directory: "${nextPath}".` };
  }
  const realCreated = stripSafeLocalExtendedPrefix(fsOps.realpathNative(nextPath));
  if (!withinPath(realRoot, realCreated) || !samePath(dirname(realCreated), cursor)) {
    return { ok: false, code: 'symlink_or_junction_denied', reason: `Parent directory escaped boundary: "${nextPath}".` };
  }
  const realSeg = basename(realCreated);
  const relPosix = [...resolvedSegments, realSeg].join('/');
  const polCheck = checkResolvedRelPolicy(relPosix, realSeg, policy);
  if (!polCheck.ok) return polCheck;
  resolvedSegments.push(realSeg);
  return { ok: true, cursor: realCreated, missingFromHere: false, existed: true, stat: probe.stat };
}

/**
 * @param {any} ctx
 * @returns {{ ok: true, cursor: string, missingFromHere: boolean, existed: boolean, stat: fs.Stats | null } | { ok: false, code: string, reason: string }}
 */
function advanceExistingOrMissingSegment(ctx) {
  const { cursor, nextPath, seg, isLast, realRoot, resolvedSegments, policy, fsOps } = ctx;
  const probe = safeLstat(nextPath, fsOps);
  if (probe.error) {
    return { ok: false, code: 'path_stat_failed', reason: `Cannot inspect path segment "${nextPath}": ${probe.error.message}` };
  }
  if (!probe.exists || !probe.stat) {
    if (policy.mode === 'read' && policy.openFile) {
      return { ok: false, code: 'path_not_found', reason: `Path does not exist: "${nextPath}".` };
    }
    return advanceMissingSegment(ctx);
  }
  if (probe.stat.isSymbolicLink()) {
    return { ok: false, code: 'symlink_or_junction_denied', reason: `Symlink or junction is denied on segment "${seg}".` };
  }
  let realNext;
  try {
    realNext = stripSafeLocalExtendedPrefix(fsOps.realpathNative(nextPath));
  } catch (/** @type {any} */ err) {
    return { ok: false, code: 'path_resolution_failed', reason: `Cannot canonicalize segment "${nextPath}": ${err?.message || 'error'}` };
  }
  const postSyntax = inspectRawTargetSyntax(realNext);
  if (!postSyntax.ok) {
    return { ok: false, code: postSyntax.code, reason: `Resolved segment violates syntax: ${postSyntax.reason}` };
  }
  if (!withinPath(realRoot, realNext) || !samePath(dirname(realNext), cursor)) {
    return { ok: false, code: 'symlink_or_junction_denied', reason: `Segment "${seg}" resolves outside parent boundary (junction/mount point).` };
  }
  const realSeg = basename(realNext);
  const relPosix = [...resolvedSegments, realSeg].join('/');
  const polCheck = checkResolvedRelPolicy(relPosix, realSeg, policy);
  if (!polCheck.ok) return polCheck;

  const typeCheck = checkSegmentTypeAndHardlinks(probe.stat, relPosix, isLast, policy);
  if (!typeCheck.ok) return typeCheck;

  resolvedSegments.push(realSeg);
  return { ok: true, cursor: realNext, missingFromHere: false, existed: true, stat: probe.stat };
}

/**
 * @param {fs.Stats} stat
 * @param {string} relPosix
 * @param {boolean} isLast
 * @param {{ mode: string, allowMultipleHardLinks: boolean }} policy
 * @returns {{ ok: true } | { ok: false, code: string, reason: string }}
 */
function checkSegmentTypeAndHardlinks(stat, relPosix, isLast, policy) {
  if (!isLast && !stat.isDirectory()) {
    return { ok: false, code: 'not_a_directory', reason: `Intermediate segment "${relPosix}" is not a directory.` };
  }
  if (isLast && policy.mode === 'write' && stat.isDirectory()) {
    return { ok: false, code: 'target_is_directory', reason: `Cannot overwrite directory "${relPosix}" as a file.` };
  }
  if (isLast && policy.mode !== 'read' && stat.isFile() && !policy.allowMultipleHardLinks && stat.nlink > 1) {
    return {
      ok: false,
      code: 'multiple_hardlinks_denied',
      reason: `Refusing mutation on multi-hardlink file "${relPosix}" (nlink=${stat.nlink}).`,
    };
  }
  return { ok: true };
}
