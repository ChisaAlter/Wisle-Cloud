/** Review ownership is fixed at submission, never inferred from the currently visible row. */
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { GIT_HARDENED_ARGS, sanitizeGitEnv } from 'dsh-shared/git-worktree';
import { BotItemError, normalizeOptionalText } from './items-validation.js';
import { extractRepoPathFromTargetKey, parseCandidateDigest } from './items-helpers.js';

const execFileAsync = promisify(execFile);
const GIT_TIMEOUT_MS = 10_000;
const HARDENED_GIT_PREFIX = Object.freeze([...GIT_HARDENED_ARGS, '-c', 'protocol.ext.allow=never']);

/** @param {string} message */
function mismatch(message) { throw new BotItemError('review_candidate_mismatch', message); }

/** @param {string} repo @param {string[]} args */
function git(repo, args) {
  try {
    return execFileSync(
      'git',
      [...HARDENED_GIT_PREFIX, ...args],
      {
        cwd: repo,
        env: sanitizeGitEnv(),
        timeout: GIT_TIMEOUT_MS,
        encoding: 'utf8',
        windowsHide: true,
        stdio: 'pipe',
      },
    ).trim();
  } catch {
    throw new BotItemError('invalid_argument', `Cannot freeze Git review (${args[0]} in ${repo})`);
  }
}

/** @param {string} repo @param {string[]} args */
export async function gitAsync(repo, args) {
  try {
    const res = await execFileAsync(
      'git',
      [...HARDENED_GIT_PREFIX, ...args],
      {
        cwd: repo,
        env: sanitizeGitEnv(),
        timeout: GIT_TIMEOUT_MS,
        encoding: 'utf8',
        windowsHide: true,
      },
    );
    return String(res?.stdout ?? '').trim();
  } catch {
    throw new BotItemError('invalid_argument', `Cannot freeze Git review (${args[0]} in ${repo})`);
  }
}

/** The item link or the execution must belong to the submitting task.
 * @param {import('node:sqlite').DatabaseSync} db @param {string} uid @param {any} command
 */
function selectDispatch(db, uid, command) {
  const rows = db.prepare(`
    WITH owned AS (
      SELECT ref AS dispatch_id FROM bot_item_links WHERE item_uid = ? AND kind = 'dispatch'
      UNION SELECT dispatch_id FROM bot_executions WHERE item_uid = ?
    )
    SELECT d.dispatch_id, coalesce(w.repo_root, e.repo_root) repo, w.worktree_path, w.branch_name,
           w.base_sha, w.status, e.receipt_json, e.execution_id, e.attempt_epoch
    FROM owned d LEFT JOIN bot_worktrees w USING(dispatch_id) LEFT JOIN bot_executions e USING(dispatch_id)
    WHERE e.item_uid IS NULL OR e.item_uid = ?
  `).all(uid, uid, uid).map(row => ({
    dispatch_id: row.dispatch_id, branch_name: row.branch_name, base_sha: row.base_sha,
    repo: row.repo, worktree_path: row.worktree_path, status: row.status,
    execution_id: row.execution_id, attempt_epoch: row.attempt_epoch,
    receiptJson: row.receipt_json ? String(row.receipt_json) : null,
    receipt: row.receipt_json ? JSON.parse(String(row.receipt_json)) : null,
  }));
  const explicit = normalizeOptionalText(command.dispatchId, 'dispatchId', 128);
  if (explicit) {
    const dispatch = rows.find(row => row.dispatch_id === explicit);
    if (!dispatch) mismatch('The requested dispatch does not belong to this item');
    return dispatch;
  }
  if (rows.length <= 1) return rows[0];
  const matches = rows.filter(row => command.candidateOid && [row.receipt?.worktree?.candidateOid, row.branch_name].includes(command.candidateOid));
  if (matches.length === 1) return matches[0];
  throw new BotItemError('invalid_argument', 'Multiple dispatches: specify the dispatchId to review');
}

/** @param {any} dispatch @param {string | null} candidateOid */
function verificationFor(dispatch, candidateOid) {
  const receipt = dispatch?.receipt;
  if (!receipt) return null;
  const exact = receipt.dispatchId === dispatch.dispatch_id && receipt.executionId === dispatch.execution_id
    && receipt.attempt === dispatch.attempt_epoch && (!candidateOid || receipt.worktree?.candidateOid === candidateOid);
  if (!exact) return null;
  const status = receipt.verifyStatus || 'not_run';
  if (status === 'passed' && (!receipt.verifyArgv?.length || receipt.verifyExitCode !== 0 || typeof receipt.verifyOutput !== 'string')) return null;
  return {
    status, argv: receipt.verifyArgv, exitCode: receipt.verifyExitCode, output: receipt.verifyOutput,
    executionId: receipt.executionId, attempt: receipt.attempt, candidateOid, machine: receipt.machineRef,
  };
}

/** @param {string | null} key @param {string} supplied @param {string} tracked */
function submissionRepo(key, supplied, tracked) {
  const repo = extractRepoPathFromTargetKey(key) || supplied || tracked;
  if (tracked && repo !== tracked) mismatch('Repository does not match the selected dispatch');
  return repo;
}

/** @param {any} dispatch */
function dispatchFingerprintOf(dispatch) {
  if (!dispatch) return 'none';
  return JSON.stringify([
    dispatch.dispatch_id ?? null,
    dispatch.repo ?? null,
    dispatch.worktree_path ?? null,
    dispatch.branch_name ?? null,
    dispatch.base_sha ?? null,
    dispatch.status ?? null,
    dispatch.execution_id ?? null,
    dispatch.attempt_epoch ?? null,
    dispatch.receiptJson ?? null,
  ]);
}

/**
 * Compute a deterministic dispatch fingerprint inside SQLite without spawning Git.
 * @param {import('node:sqlite').DatabaseSync} db @param {string} uid @param {any} command
 */
export function computeDispatchFingerprint(db, uid, command) {
  return dispatchFingerprintOf(selectDispatch(db, uid, command));
}

/** @param {any} dispatch @param {any} command */
function parseCandidateInputs(dispatch, command) {
  const work = dispatch?.receipt?.worktree;
  const deliveredOid = work?.hasChanges ? work.candidateOid : null;
  const source = normalizeOptionalText(command.candidateOid, 'candidateOid', 128) || deliveredOid;
  const key = normalizeOptionalText(command.targetKey, 'targetKey', 512);
  const expected = normalizeOptionalText(command.expectedOid, 'expectedOid', 128);
  const repo = submissionRepo(key, command.repoPath, dispatch?.repo);
  if (!source && (work?.hasChanges || (dispatch?.status === 'retained' && !work))) {
    throw new BotItemError('invalid_argument', 'Submit the candidate commit for this retained worktree');
  }
  return { deliveredOid, source, key, expected, repo };
}

/** @param {any} dispatch @param {any} command */
function resolveCandidate(dispatch, command) {
  const { deliveredOid, source, key, expected, repo } = parseCandidateInputs(dispatch, command);
  const candidateOid = repo && source ? git(repo, ['rev-parse', '--verify', '--end-of-options', `${source}^{commit}`]) : source;
  if (deliveredOid && candidateOid !== deliveredOid) mismatch('Candidate differs from the selected execution receipt');
  return { repo, candidateOid, key, expected };
}

/** @param {any} dispatch @param {any} command */
async function resolveCandidateAsync(dispatch, command) {
  const { deliveredOid, source, key, expected, repo } = parseCandidateInputs(dispatch, command);
  const candidateOid = repo && source ? await gitAsync(repo, ['rev-parse', '--verify', '--end-of-options', `${source}^{commit}`]) : source;
  if (deliveredOid && candidateOid !== deliveredOid) mismatch('Candidate differs from the selected execution receipt');
  return { repo, candidateOid, key, expected };
}

/** @param {any} dispatch @param {string} repo @param {string | null} candidateOid */
function bindCheckout(dispatch, repo, candidateOid) {
  const worktreePath = dispatch?.status === 'cleaned' ? null : dispatch?.worktree_path || null;
  const head = worktreePath && candidateOid ? git(worktreePath, ['rev-parse', 'HEAD']) : null;
  const frozenHeadOid = head && head !== candidateOid ? head : null;
  if (frozenHeadOid && git(repo, ['rev-parse', '--verify', '--end-of-options', `${candidateOid}^1`]) !== frozenHeadOid) mismatch('Worker base changed before submission');
  return { worktreePath, frozenHeadOid };
}

/** @param {any} dispatch @param {string | null} worktreePath @param {string | null} frozenHeadOid @param {string | null} candidateOid */
function buildDeliveryBinding(dispatch, worktreePath, frozenHeadOid, candidateOid) {
  return {
    dispatchId: dispatch?.dispatch_id, worktreePath, frozenHeadOid,
    branchName: dispatch?.branch_name, baseRef: dispatch?.base_sha,
    verification: verificationFor(dispatch, candidateOid),
  };
}

/** @param {any} db @param {string} uid @param {any} command */
export function freezeDelivery(db, uid, command) {
  const dispatch = selectDispatch(db, uid, command);
  const { repo, candidateOid, key, expected } = resolveCandidate(dispatch, command);
  const targetRef = key?.slice(key.lastIndexOf('::') + 2) || command.targetRef
    || (candidateOid && repo ? git(repo, ['symbolic-ref', '--short', 'HEAD']) : null);
  const targetKey = key || (repo && candidateOid ? `${repo}::${targetRef}` : null);
  const expectedOid = expected || (targetKey && repo ? git(repo, ['rev-parse', '--verify', '--end-of-options', `${targetRef}^{commit}`]) : null);
  const { worktreePath, frozenHeadOid } = bindCheckout(dispatch, repo, candidateOid);
  const binding = buildDeliveryBinding(dispatch, worktreePath, frozenHeadOid, candidateOid);
  return { candidateOid, expectedOid, targetKey, binding };
}

/** @param {string | null} explicit @param {string | null} repo @param {string | null} candidateOid */
async function resolveTargetRefAsync(explicit, repo, candidateOid) {
  if (explicit) return explicit;
  return candidateOid && repo ? gitAsync(repo, ['symbolic-ref', '--short', 'HEAD']) : null;
}

/** @param {string | null} expected @param {string | null} targetKey @param {string | null} repo @param {string | null} targetRef */
async function resolveExpectedOidAsync(expected, targetKey, repo, targetRef) {
  if (expected) return expected;
  return targetKey && repo ? gitAsync(repo, ['rev-parse', '--verify', '--end-of-options', `${targetRef}^{commit}`]) : null;
}

/**
 * Freeze Git delivery metadata asynchronously outside SQLite write transactions.
 * @param {any} db @param {string} uid @param {any} command
 */
export async function freezeDeliveryAsync(db, uid, command) {
  const dispatch = selectDispatch(db, uid, command);
  const { repo, candidateOid, key, expected } = await resolveCandidateAsync(dispatch, command);
  const worktreePath = dispatch?.status === 'cleaned' ? null : (dispatch?.worktree_path ? String(dispatch.worktree_path) : null);
  const explicitTargetRef = key?.slice(key.lastIndexOf('::') + 2) || command.targetRef || null;

  const [targetRef, head] = await Promise.all([
    resolveTargetRefAsync(explicitTargetRef ? String(explicitTargetRef) : null, repo, candidateOid),
    worktreePath && candidateOid ? gitAsync(worktreePath, ['rev-parse', 'HEAD']) : Promise.resolve(null),
  ]);

  const targetKey = key || (repo && candidateOid ? `${repo}::${targetRef}` : null);
  const frozenHeadOid = head && head !== candidateOid ? head : null;

  const [expectedOid, parentOid] = await Promise.all([
    resolveExpectedOidAsync(expected, targetKey, repo, targetRef),
    frozenHeadOid ? gitAsync(repo, ['rev-parse', '--verify', '--end-of-options', `${candidateOid}^1`]) : Promise.resolve(null),
  ]);

  if (frozenHeadOid && parentOid !== frozenHeadOid) mismatch('Worker base changed before submission');
  const binding = buildDeliveryBinding(dispatch, worktreePath, frozenHeadOid, candidateOid);
  return {
    candidateOid, expectedOid, targetKey, binding,
    dispatchFingerprint: dispatchFingerprintOf(dispatch),
  };
}

/** Hold synthetic commits across GC while a review is active. @param {any} review @param {boolean} pin */
export function holdCandidate(review, pin) {
  if (!review?.frozenHeadOid || !review.targetKey) return;
  const repo = extractRepoPathFromTargetKey(review.targetKey);
  if (!repo) return;
  const ref = `refs/wisle/reviews/${Buffer.from(review.reviewUid).toString('hex')}`;
  if (pin) git(repo, ['update-ref', ref, review.candidateOid, '']);
  else git(repo, ['update-ref', '-d', ref, review.candidateOid]);
}

/** Asynchronously pin or unpin synthetic commits across GC outside SQLite write transactions.
 * @param {any} review @param {boolean} pin
 */
export async function holdCandidateAsync(review, pin) {
  if (!review?.frozenHeadOid || !review.targetKey) return;
  const repo = extractRepoPathFromTargetKey(review.targetKey);
  if (!repo) return;
  const ref = `refs/wisle/reviews/${Buffer.from(review.reviewUid).toString('hex')}`;
  if (pin) await gitAsync(repo, ['update-ref', ref, review.candidateOid, '']);
  else await gitAsync(repo, ['update-ref', '-d', ref, review.candidateOid]);
}

/** The immutable submission event is the source of both the note and dispatch binding.
 * @param {any} review @param {any} event
 */
export function projectDelivery(review, event) {
  if (!review) return null;
  const data = event ? JSON.parse(event.data) : {};
  const code = review.targetKey || review.candidateOid || ['git-tree', 'commit-oid'].includes(parseCandidateDigest(review.candidateDigest).kind);
  return {
    ...review, ...data.binding, kind: code ? 'code' : 'report',
    summary: data.note ?? null, submittedBy: event ? JSON.parse(event.actor) : null,
  };
}
