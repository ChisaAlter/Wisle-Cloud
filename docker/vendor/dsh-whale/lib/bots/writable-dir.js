import { assertNoGitAncestor, isV1WhaleHomeOverlap, validateWorkspaceBoundary } from 'dsh-shared/workspace-access';
import { botMetaDir } from './fs-home.js';

/**
 * Validate a non-`<botHome>` writable or `tool-office` export directory:
 * rejects syntax attacks, `$DSH_HOME/data/whale/`, `$DSH_HOME`, system/credential dirs,
 * AND asserts via `assertNoGitAncestor` (up to volume root) that no `.git` or bare Git repo exists.
 * @param {unknown} dirPath
 * @param {{ dshHome?: string, extraForbiddenRoots?: string[], fsOverrides?: any }} [options]
 * @returns {{ ok: true, canonicalPath: string } | { ok: false, code: string, reason: string }}
 */
export function validateNonGitWritableDir(dirPath, options = {}) {
  const dshHome = typeof options.dshHome === 'string' ? options.dshHome.trim() : '';
  const extraForbiddenRoots = Array.isArray(options.extraForbiddenRoots) ? [...options.extraForbiddenRoots] : [];
  if (dshHome) extraForbiddenRoots.push(botMetaDir(dshHome));

  const boundary = validateWorkspaceBoundary(dirPath, { dshHome, extraForbiddenRoots });
  if (!boundary.ok) return boundary;
  if (dshHome && isV1WhaleHomeOverlap(boundary.canonicalPath, dshHome)) {
    return { ok: false, code: 'v1_whale_home_denied', reason: 'Writable directory overlaps isolated v1 whale home ($DSH_HOME/data/whale/).' };
  }
  try {
    assertNoGitAncestor(boundary.canonicalPath, options.fsOverrides);
  } catch (/** @type {any} */ err) {
    return {
      ok: false,
      code: String(err?.code || 'git_ancestor_denied'),
      reason: String(err?.message || 'Directory has a Git ancestor and cannot be used as a non-Git writable directory.'),
    };
  }
  return { ok: true, canonicalPath: boundary.canonicalPath };
}
