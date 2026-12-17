/**
 * Deep shared workspace authorization, boundary validation, monotonic scope clamping,
 * and write-target extraction primitives for first-party vendored plugins.
 *
 * Security invariants:
 * - Pre-fold syntax inspection rejects NTFS ADS (`:` outside legal drive `X:\`),
 *   extended/device prefixes (`\\?\`, `\\.\`, `\??\`), unauthorized UNC (`\\`/`//`),
 *   trailing dots/spaces on any segment, and Windows reserved device names
 *   (`CON/PRN/AUX/NUL/COM1-9/LPT1-9`) BEFORE `path.resolve` folds segments.
 * - Real containment via `canonicalExistingPath` rejects dangling symlinks and
 *   symlink/junction escapes outside declared `trustedRoots`.
 * - `validateWorkspaceBoundary` enforces bidirectional `overlapsSubtree` checks
 *   against `$HOME` ancestors, `$DSH_HOME`, system/credential trees, and extra forbidden roots.
 * - `clampTaskScope` monotonically narrows scope ceilings and writePaths, returning
 *   an explicit `writeDenied: true` flag when the writePaths intersection is empty.
 */
import fs from 'node:fs';
import { isAbsolute, parse, relative, resolve } from 'node:path';
import {
  canonicalExistingPath,
  stripSafeLocalExtendedPrefix,
  withinPath,
} from './path-guard.mjs';
import { openAuthorizedPathHandleInternal } from './workspace-access-handle.mjs';
import {
  checkHighRiskBoundary,
  checkNoGitAncestorInternal,
  collectBoundaryAnchors,
  inspectRawTargetSyntax,
  isV1WhaleHomeOverlapInternal,
  matchesRelPathRules,
  normalizeRelativeRulePath,
  overlapsSubtreeInternal,
  realpathNativeLocal,
} from './workspace-access-helpers.mjs';

export const SCOPE_CEILINGS = Object.freeze(['readonly', 'research', 'docs', 'development']);

/** @type {Readonly<Record<string, number>>} */
export const SCOPE_RANK = Object.freeze({
  readonly: 0,
  research: 1,
  docs: 2,
  development: 3,
});

const VALID_OPERATION_KINDS = Object.freeze(new Set(['read', 'write', 'delete', 'move']));
const DOC_EXT_RE = /\.(md|mdx|txt|rst|adoc)$/i;
const PATCH_PATH_RE = /^\*\*\*\s+(?:Add File|Update File|Delete File|Move to):\s*(.+)$/i;

const TARGET_PATH_KEYS = Object.freeze([
  'file_path', 'path', 'target_path', 'filePath',
  'source', 'src', 'from', 'old_path', 'oldPath',
  'destination', 'dest', 'new_path', 'newPath', 'to',
]);

/** @param {string} a @param {string} b */
export function overlapsSubtree(a, b) { return overlapsSubtreeInternal(a, b); }

/** @param {string} candidatePath @param {unknown} dshHome */
export function isV1WhaleHomeOverlap(candidatePath, dshHome) { return isV1WhaleHomeOverlapInternal(candidatePath, dshHome); }

/**
 * Non-throwing check verifying `dirPath` and every ancestor up to volume root contain no `.git` or bare Git repo.
 * @param {unknown} dirPath
 * @param {{ lstatSync?: typeof fs.lstatSync }} [fsOverrides]
 */
export function checkNoGitAncestor(dirPath, fsOverrides = {}) { return checkNoGitAncestorInternal(dirPath, fsOverrides); }

/**
 * Assert `dirPath` has no `.git` ancestor or bare Git repo up to volume root. Throws Error with `.code` on violation.
 * @param {unknown} dirPath
 * @param {{ lstatSync?: typeof fs.lstatSync }} [fsOverrides]
 */
export function assertNoGitAncestor(dirPath, fsOverrides = {}) {
  const verdict = checkNoGitAncestorInternal(dirPath, fsOverrides);
  if (!verdict.ok) {
    throw Object.assign(new Error(verdict.reason), {
      code: verdict.code,
      ...(verdict.ancestor ? { ancestor: verdict.ancestor } : {}),
      ...(verdict.marker ? { marker: verdict.marker } : {}),
    });
  }
  return verdict;
}

/**
 * Validate a candidate workspace directory path against syntax attacks, filesystem roots,
 * `$HOME` ancestors, `$DSH_HOME`, system/credential directories, and caller-supplied
 * `extraForbiddenRoots`. Never throws.
 * @param {unknown} rawPath
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[] }} [options]
 * @returns {{ ok: true, canonicalPath: string } | { ok: false, code: string, reason: string }}
 */
export function validateWorkspaceBoundary(rawPath, { dshHome = '', extraForbiddenRoots = [] } = {}) {
  const syntax = inspectRawTargetSyntax(rawPath);
  if (!syntax.ok) return syntax;
  const trimmed = syntax.trimmed;
  if (!isAbsolute(trimmed)) {
    return { ok: false, code: 'relative_path_denied', reason: 'Workspace path must be an absolute local path.' };
  }

  let canonical;
  try {
    canonical = realpathNativeLocal(trimmed);
  } catch (/** @type {any} */ err) {
    const code = err?.code === 'UNSAFE_EXTENDED_PATH' ? 'extended_or_device_path_denied' : 'workspace_not_found';
    return { ok: false, code, reason: `Cannot resolve workspace path: ${trimmed}` };
  }

  try {
    if (!fs.statSync(canonical).isDirectory()) {
      return { ok: false, code: 'not_a_directory', reason: `Workspace path is not a directory: ${canonical}` };
    }
  } catch {
    return { ok: false, code: 'workspace_not_found', reason: `Workspace directory does not exist: ${trimmed}` };
  }

  const resolvedSyntax = inspectRawTargetSyntax(canonical);
  if (!resolvedSyntax.ok) {
    return { ok: false, code: resolvedSyntax.code, reason: `Resolved workspace path is unsafe: ${resolvedSyntax.reason}` };
  }
  if (parse(canonical).root === canonical) {
    return { ok: false, code: 'filesystem_root_denied', reason: 'Filesystem root cannot be used as a workspace.' };
  }

  const extras = Array.isArray(extraForbiddenRoots) ? extraForbiddenRoots : [];
  const anchors = collectBoundaryAnchors(typeof dshHome === 'string' ? dshHome : '', extras);
  const boundaryCheck = checkHighRiskBoundary(canonical, anchors);
  if (!boundaryCheck.ok) return boundaryCheck;

  return { ok: true, canonicalPath: canonical };
}

/**
 * Compute path-level intersection of two relative writePaths allowlists (`a ∩ b`).
 * @param {string[]} requestedPaths
 * @param {string[]} parentPaths
 * @returns {string[]}
 */
export function intersectWritePaths(requestedPaths, parentPaths) {
  /** @type {string[]} */
  const out = [];
  const seen = new Set();
  for (const reqRaw of requestedPaths) {
    const req = normalizeRelativeRulePath(reqRaw);
    if (!req) continue;
    for (const parRaw of parentPaths) {
      const par = normalizeRelativeRulePath(parRaw);
      if (!par) continue;
      let match = '';
      if (matchesRelPathRules(req, [par])) match = req;
      else if (matchesRelPathRules(par, [req])) match = par;
      if (!match) continue;
      const dedupeKey = process.platform === 'win32' ? match.toLowerCase() : match;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      out.push(match);
    }
  }
  return out;
}

/** @param {unknown} raw */
function normalizeCeiling(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  return SCOPE_CEILINGS.includes(trimmed) ? trimmed : '';
}

/** @param {unknown} raw */
function normalizeScopeInput(raw) {
  if (!raw || typeof raw !== 'object') {
    return { scopeCeiling: '', hasWritePaths: false, writePaths: /** @type {string[]} */ ([]), writeDenied: false, handoffId: '' };
  }
  const obj = /** @type {Record<string, any>} */ (raw);
  const hasWritePaths = Array.isArray(obj.writePaths) && obj.writePaths.length > 0;
  const cleaned = hasWritePaths
    ? obj.writePaths.map((/** @type {unknown} */ p) => normalizeRelativeRulePath(p)).filter(Boolean)
    : [];
  const invalidOnly = hasWritePaths && cleaned.length === 0;
  return {
    scopeCeiling: normalizeCeiling(obj.scopeCeiling),
    hasWritePaths,
    writePaths: cleaned,
    writeDenied: obj.writeDenied === true || invalidOnly,
    handoffId: typeof obj.handoffId === 'string' && obj.handoffId.trim() ? obj.handoffId.trim() : '',
  };
}

/**
 * Monotonically clamp a child scope against a parent scope ceiling & writePaths.
 * A child scope can narrow the parent scope, never widen it. When both specify
 * `writePaths` and their intersection is empty, explicitly returns `writeDenied: true`.
 * @param {{ scopeCeiling?: string, writePaths?: string[], writeDenied?: boolean, handoffId?: string } | null | undefined} parentScope
 * @param {{ scopeCeiling?: string, writePaths?: string[], writeDenied?: boolean } | null | undefined} childScope
 * @returns {{ scopeCeiling?: string, writePaths: string[], writeDenied: boolean, reason?: string, handoffId?: string }}
 */
export function clampTaskScope(parentScope, childScope) {
  const parent = normalizeScopeInput(parentScope);
  const child = normalizeScopeInput(childScope);
  const handoffTag = parent.handoffId ? { handoffId: parent.handoffId } : {};

  let ceiling = '';
  if (parent.scopeCeiling && child.scopeCeiling) {
    ceiling = SCOPE_RANK[child.scopeCeiling] <= SCOPE_RANK[parent.scopeCeiling]
      ? child.scopeCeiling
      : parent.scopeCeiling;
  } else {
    ceiling = parent.scopeCeiling || child.scopeCeiling;
  }

  const ceilingTag = ceiling ? { scopeCeiling: ceiling } : {};
  if (ceiling === 'readonly' || ceiling === 'research') {
    return { ...ceilingTag, writePaths: [], writeDenied: true, ...handoffTag };
  }
  if (parent.writeDenied || child.writeDenied) {
    return { ...ceilingTag, writePaths: [], writeDenied: true, ...handoffTag };
  }
  if (parent.writePaths.length > 0 && child.writePaths.length > 0) {
    const intersected = intersectWritePaths(child.writePaths, parent.writePaths);
    if (intersected.length === 0) {
      return {
        ...ceilingTag,
        writePaths: [],
        writeDenied: true,
        reason: 'empty_write_paths_intersection',
        ...handoffTag,
      };
    }
    return { ...ceilingTag, writePaths: intersected, writeDenied: false, ...handoffTag };
  }
  const effectivePaths = parent.writePaths.length > 0 ? [...parent.writePaths] : [...child.writePaths];
  return { ...ceilingTag, writePaths: effectivePaths, writeDenied: false, ...handoffTag };
}

/**
 * Extract file paths referenced by an `apply_patch` payload (`*** Add/Update/Delete File / Move to`).
 * @param {string} patchText
 * @returns {string[] | null}
 */
export function extractPatchTargets(patchText) {
  if (typeof patchText !== 'string' || !patchText.trim()) return null;
  /** @type {string[]} */
  const targets = [];
  for (const line of patchText.split(/\r?\n/)) {
    const match = PATCH_PATH_RE.exec(line.trim());
    if (match && match[1]?.trim()) targets.push(match[1].trim());
  }
  return targets.length > 0 ? targets : null;
}

/** @param {Record<string, any>} obj */
function collectObjectTargets(obj) {
  /** @type {string[]} */
  const found = [];
  for (const key of TARGET_PATH_KEYS) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim()) found.push(val.trimStart());
  }
  return found;
}

/** @param {unknown[]} edits */
function extractEditArrayTargets(edits) {
  /** @type {string[]} */
  const targets = [];
  for (const entry of edits) {
    const found = entry && typeof entry === 'object' ? collectObjectTargets(/** @type {Record<string, any>} */ (entry)) : [];
    if (found.length === 0) return null;
    targets.push(...found);
  }
  return targets.length > 0 ? targets : null;
}

/**
 * Extract raw write/edit/delete/move target paths from a tool invocation's arguments.
 * Returns `null` when target paths cannot be reliably determined (fail-closed).
 * @param {string} toolName
 * @param {any} args
 * @returns {string[] | null}
 */
export function extractWriteTargets(toolName, args) {
  if (!args || typeof args !== 'object') return null;
  const normTool = String(toolName || '').trim().toLowerCase();
  if (normTool === 'apply_patch') {
    const payload = typeof args.input === 'string' ? args.input : (typeof args.patch === 'string' ? args.patch : '');
    return payload ? extractPatchTargets(payload) : null;
  }
  const direct = collectObjectTargets(args);
  if (direct.length > 0) return direct;
  return Array.isArray(args.edits) ? extractEditArrayTargets(args.edits) : null;
}

/**
 * @param {Array<{ rootId: string, canonicalPath: string, allowGitRepo?: boolean }>} rawRoots
 * @param {string} [dshHome]
 * @returns {{ ok: true, roots: Array<{ rootId: string, canonicalPath: string, allowGitRepo: boolean }> } | { ok: false, code: string, reason: string }}
 */
function normalizeTrustedRoots(rawRoots, dshHome = '') {
  if (!Array.isArray(rawRoots) || rawRoots.length === 0) {
    return { ok: false, code: 'missing_trusted_roots', reason: 'At least one trustedRoot is required.' };
  }
  /** @type {Array<{ rootId: string, canonicalPath: string, allowGitRepo: boolean }>} */
  const roots = [];
  for (const item of rawRoots) {
    if (!item || typeof item.rootId !== 'string' || !item.rootId.trim() || typeof item.canonicalPath !== 'string') {
      return { ok: false, code: 'invalid_trusted_root', reason: 'Each trustedRoot requires rootId and canonicalPath.' };
    }
    let resolvedRoot;
    try {
      resolvedRoot = stripSafeLocalExtendedPrefix(canonicalExistingPath(item.canonicalPath.trim()));
    } catch {
      return { ok: false, code: 'invalid_trusted_root', reason: `Cannot canonicalize trustedRoot "${item.rootId}".` };
    }
    const syntax = inspectRawTargetSyntax(resolvedRoot);
    if (!syntax.ok) {
      return { ok: false, code: 'invalid_trusted_root', reason: `Trusted root "${item.rootId}" failed syntax validation.` };
    }
    if (dshHome && isV1WhaleHomeOverlapInternal(resolvedRoot, dshHome)) {
      return {
        ok: false,
        code: 'v1_whale_home_denied',
        reason: `Trusted root "${item.rootId}" overlaps isolated v1 whale home ($DSH_HOME/data/whale/).`,
      };
    }
    roots.push({ rootId: item.rootId.trim(), canonicalPath: resolvedRoot, allowGitRepo: item.allowGitRepo === true });
  }
  return { ok: true, roots };
}

/**
 * @param {string} targetCanonical
 * @param {Array<{ rootId: string, canonicalPath: string, allowGitRepo: boolean }>} roots
 */
function matchMostSpecificRoot(targetCanonical, roots) {
  /** @type {{ rootId: string, canonicalPath: string, allowGitRepo: boolean } | null} */
  let best = null;
  for (const root of roots) {
    if (!withinPath(root.canonicalPath, targetCanonical)) continue;
    if (!best || root.canonicalPath.length > best.canonicalPath.length) {
      best = root;
    }
  }
  return best;
}

/**
 * @param {string} rawTarget
 * @param {Array<{ rootId: string, canonicalPath: string, allowGitRepo: boolean }>} roots
 * @param {'read'|'write'|'delete'|'move'} kind
 * @param {{ scopeCeiling: string, writePaths: string[], protectedPaths: string[] }} policy
 * @returns {{ ok: true, target: { rootId: string, relPath: string, canonicalPath: string } } | { ok: false, code: string, reason: string }}
 */
function authorizeSingleTarget(rawTarget, roots, kind, policy) {
  const preSyntax = inspectRawTargetSyntax(rawTarget);
  if (!preSyntax.ok) return preSyntax;
  const trimmed = preSyntax.trimmed;

  let canonicalTarget;
  try {
    const candidate = isAbsolute(trimmed) ? resolve(trimmed) : resolve(roots[0].canonicalPath, trimmed);
    canonicalTarget = stripSafeLocalExtendedPrefix(canonicalExistingPath(candidate));
  } catch (/** @type {any} */ err) {
    const code = err?.code === 'DANGLING_SYMLINK' ? 'dangling_symlink_denied' : 'path_resolution_failed';
    return { ok: false, code, reason: `Cannot safely resolve target "${trimmed}": ${err?.message || 'invalid path'}` };
  }

  const postSyntax = inspectRawTargetSyntax(canonicalTarget);
  if (!postSyntax.ok) {
    return { ok: false, code: postSyntax.code, reason: `Resolved target "${trimmed}" violates path syntax: ${postSyntax.reason}` };
  }

  const matchedRoot = matchMostSpecificRoot(canonicalTarget, roots);
  if (!matchedRoot) {
    return { ok: false, code: 'outside_trusted_roots', reason: `Target "${trimmed}" escapes all trustedRoots.` };
  }

  const relRaw = relative(matchedRoot.canonicalPath, canonicalTarget);
  const relPath = relRaw === '' ? '' : relRaw.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
  if (relPath === '..' || relPath.startsWith('../') || isAbsolute(relPath)) {
    return { ok: false, code: 'outside_trusted_roots', reason: `Target "${trimmed}" escapes root "${matchedRoot.rootId}".` };
  }

  const parts = relPath ? relPath.split('/') : [];
  if (!matchedRoot.allowGitRepo && parts.some((seg) => seg.toLowerCase() === '.git')) {
    return { ok: false, code: 'git_metadata_denied', reason: `Accessing .git metadata is denied for "${trimmed}".` };
  }

  if (kind !== 'read') {
    const mutationCheck = authorizeMutationTarget(trimmed, relPath, policy);
    if (!mutationCheck.ok) return mutationCheck;
  }

  return { ok: true, target: { rootId: matchedRoot.rootId, relPath, canonicalPath: canonicalTarget } };
}

/** @param {string} trimmed @param {string} relPath @param {{ scopeCeiling: string, writePaths: string[], protectedPaths: string[] }} policy @returns {{ ok: true } | { ok: false, code: string, reason: string }} */
function authorizeMutationTarget(trimmed, relPath, policy) {
  if (!relPath) return deny('root_modification_denied', `Cannot mutate workspace root directly: ${trimmed}`);
  if (policy.protectedPaths.length > 0 && matchesRelPathRules(relPath, policy.protectedPaths)) {
    return deny('protected_path_denied', `Target "${relPath}" is protected from modification.`);
  }
  if (policy.scopeCeiling === 'docs' && !DOC_EXT_RE.test(relPath)) {
    return deny('docs_only_denied', `scopeCeiling="docs" only permits .md/.mdx/.txt/.rst/.adoc targets, got "${relPath}".`);
  }
  if (policy.writePaths.length > 0 && !matchesRelPathRules(relPath, policy.writePaths)) {
    return deny('write_path_denied', `Target "${relPath}" is outside allowed writePaths.`);
  }
  return { ok: true };
}

/** @param {Set<string> | string[] | undefined} raw @returns {string[]} */
function normalizeProtectedPaths(raw) {
  if (!raw) return [];
  const entries = raw instanceof Set ? [...raw] : (Array.isArray(raw) ? raw : []);
  return entries.map((item) => normalizeRelativeRulePath(item)).filter(Boolean);
}

/** @param {any} context @param {'read'|'write'|'delete'|'move'} kind @returns {{ ok: true, policy: { scopeCeiling: string, writePaths: string[], protectedPaths: string[] } } | { ok: false, code: string, reason: string }} */
function resolveAccessPolicy(context, kind) {
  const rawCeiling = context.scopeCeiling;
  const scopeCeiling = rawCeiling === undefined ? '' : normalizeCeiling(rawCeiling);
  if (rawCeiling !== undefined && !scopeCeiling) return deny('invalid_scope_ceiling', `Invalid scopeCeiling: ${String(rawCeiling)}`);
  const hasRawWritePaths = Array.isArray(context.writePaths) && context.writePaths.length > 0;
  const cleanedWritePaths = hasRawWritePaths
    ? context.writePaths.map((/** @type {unknown} */ entry) => normalizeRelativeRulePath(entry)).filter(Boolean)
    : [];
  const writeDenied = context.writeDenied === true || (hasRawWritePaths && cleanedWritePaths.length === 0);

  if (kind !== 'read') {
    if (scopeCeiling === 'readonly' || scopeCeiling === 'research') {
      return deny('scope_denied', `Operation "${kind}" is denied under scopeCeiling="${scopeCeiling}".`);
    }
    if (writeDenied) return deny('write_denied', `Operation "${kind}" is denied because writeDenied is active.`);
  }
  return { ok: true, policy: { scopeCeiling, writePaths: cleanedWritePaths, protectedPaths: normalizeProtectedPaths(context.protectedRelPaths) } };
}

/**
 * Authorize a workspace filesystem operation against `trustedRoots`, `scopeCeiling`,
 * `writePaths`, `writeDenied`, and `protectedRelPaths`.
 * @param {{
 *   trustedRoots: Array<{ rootId: string, canonicalPath: string, allowGitRepo?: boolean }>,
 *   scopeCeiling?: 'readonly' | 'research' | 'docs' | 'development',
 *   writePaths?: string[],
 *   writeDenied?: boolean,
 *   protectedRelPaths?: Set<string> | string[],
 *   dshHome?: string,
 * }} context
 * @param {{
 *   tool?: string,
 *   kind: 'read' | 'write' | 'delete' | 'move',
 *   rawTargets: string[],
 * }} operation
 * @returns {{ ok: true, resolvedTargets: Array<{ rootId: string, relPath: string, canonicalPath: string }> } | { ok: false, code: string, reason: string }}
 */
export function authorizeWorkspaceAccess(context, operation) {
  if (!context || typeof context !== 'object' || !operation || typeof operation !== 'object') {
    return { ok: false, code: 'invalid_argument', reason: 'Both context and operation objects are required.' };
  }
  const kind = operation.kind;
  if (typeof kind !== 'string' || !VALID_OPERATION_KINDS.has(kind)) {
    return { ok: false, code: 'invalid_operation', reason: `Unsupported operation kind: ${String(kind)}` };
  }
  if (!Array.isArray(operation.rawTargets) || operation.rawTargets.length === 0) {
    return { ok: false, code: 'missing_targets', reason: 'At least one target path is required.' };
  }

  const dshHome = typeof context.dshHome === 'string' ? context.dshHome.trim() : '';
  const rootCheck = normalizeTrustedRoots(context.trustedRoots, dshHome);
  if (!rootCheck.ok) return rootCheck;

  const policyCheck = resolveAccessPolicy(context, /** @type {'read'|'write'|'delete'|'move'} */ (kind));
  if (!policyCheck.ok) return policyCheck;

  /** @type {Array<{ rootId: string, relPath: string, canonicalPath: string }>} */
  const resolvedTargets = [];
  for (const rawTarget of operation.rawTargets) {
    const verdict = authorizeSingleTarget(rawTarget, rootCheck.roots, /** @type {'read'|'write'|'delete'|'move'} */ (kind), policyCheck.policy);
    if (!verdict.ok) return verdict;
    if (dshHome && isV1WhaleHomeOverlapInternal(verdict.target.canonicalPath, dshHome)) {
      return { ok: false, code: 'v1_whale_home_denied', reason: `Target "${rawTarget}" overlaps isolated v1 whale home ($DSH_HOME/data/whale/).` };
    }
    resolvedTargets.push(verdict.target);
  }
  return { ok: true, resolvedTargets };
}

/** @param {string} code @param {string} reason @returns {{ ok: false, code: string, reason: string }} */
const deny = (code, reason) => ({ ok: false, code, reason });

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
export function openAuthorizedPathHandle(rootCanonical, rawTarget, options = {}) {
  return openAuthorizedPathHandleInternal(rootCanonical, rawTarget, options);
}
