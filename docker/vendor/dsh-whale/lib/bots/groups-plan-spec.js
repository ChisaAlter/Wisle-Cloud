/**
 * Versioned `ExecutionSpec` normalization and verification-evidence predicates
 * for Coordinator Plan-Gate steps (`groups-plan-gate.js` & `groups-plan-runner.js`).
 */
import path from 'node:path';
import { parseAndValidateVerifyCommand } from 'dsh-shared/verify-command';
import { validateWorkspaceBoundary } from 'dsh-shared/workspace-access';
import {
  EXECUTION_SPEC_VERSION,
  VALID_INTO_MODES,
  resolveVerifyProfileCommand,
} from './execution-spec.js';

/** @param {unknown} value */
const cleanStr = (value) => (typeof value === 'string' && value.trim() ? value.trim() : '');

/** @param {any} src @param {string} stepId @param {any} options */
function validateStepVerifyConfig(src, stepId, options) {
  const rawVerifyCmd = cleanStr(src?.verifyCmd);
  if (rawVerifyCmd && options.allowCustomVerifyCmd !== true) {
    throw Object.assign(
      new Error(`Plan step ${stepId} attempted unauthorized freeform verifyCmd; use an allowlisted verifyProfileId instead.`),
      { code: 'unauthorized_verify_cmd', data: { stepId } },
    );
  }
  if (rawVerifyCmd) {
    const check = parseAndValidateVerifyCommand(rawVerifyCmd);
    if (!check.ok) {
      throw Object.assign(new Error(`Plan step ${stepId} invalid verifyCmd: ${check.error}`), {
        code: 'invalid_verify_cmd', data: { stepId },
      });
    }
  }
  const verifyProfileId = cleanStr(src?.verifyProfileId) || null;
  if (verifyProfileId) resolveVerifyProfileCommand(verifyProfileId, options.customVerifyProfiles ?? null);
  return { verifyProfileId, verifyCmd: rawVerifyCmd || null };
}

/** @param {any} src @param {string} stepId @param {any} options */
function validateStepCwdAndInto(src, stepId, options) {
  const rawInto = cleanStr(src?.into);
  if (rawInto && !VALID_INTO_MODES.includes(rawInto)) {
    throw Object.assign(new Error(`Plan step ${stepId} has invalid 'into' mode: ${rawInto}`), {
      code: 'invalid_argument', data: { stepId, into: rawInto },
    });
  }
  const cwd = cleanStr(src?.cwd) || null;
  if (cwd && cwd.includes('\0')) {
    throw Object.assign(new Error(`Plan step ${stepId} has invalid cwd`), { code: 'invalid_argument', data: { stepId } });
  }
  if (cwd && path.isAbsolute(cwd)) {
    const check = validateWorkspaceBoundary(cwd, { dshHome: options.dshHome || '' });
    if (!check.ok && check.code !== 'workspace_not_found') {
      throw Object.assign(new Error(`Plan step ${stepId} unsafe cwd: ${check.reason}`), {
        code: 'unsafe_worker_cwd', data: { stepId, boundaryCode: check.code },
      });
    }
  }
  return { cwd, rawInto };
}

/** @param {any} src @param {string} stepId */
function validateStepWorkerRuntime(src, stepId) {
  const workerAgent = cleanStr(src?.workerAgent) || null;
  const rawRuntime = cleanStr(src?.workerRuntime);
  if (rawRuntime && rawRuntime !== 'native' && rawRuntime !== 'acp') {
    throw Object.assign(new Error(`Plan step ${stepId} has invalid workerRuntime: ${rawRuntime}`), {
      code: 'invalid_argument', data: { stepId, workerRuntime: rawRuntime },
    });
  }
  const workerRuntime = rawRuntime || (workerAgent && workerAgent.toLowerCase() !== 'wisle-core' ? 'acp' : 'native');
  return {
    workerAgent,
    workerRuntime,
    workerLabel: cleanStr(src?.workerLabel) || workerAgent || 'Wisle Core',
    workerModel: cleanStr(src?.workerModel) || null,
  };
}

/** @param {Record<string, any>} entries */
function pickDefinedFields(entries) {
  /** @type {Record<string, any>} */
  const out = {};
  for (const [k, v] of Object.entries(entries)) {
    if (v !== null && v !== undefined && v !== '') out[k] = v;
  }
  return out;
}

/** @param {any} raw @param {string} stepId */
function extractNestedSpecAndVersion(raw, stepId) {
  const nested = raw?.executionSpec && typeof raw.executionSpec === 'object' ? raw.executionSpec : null;
  const version = nested?.version ?? raw?.executionSpecVersion ?? EXECUTION_SPEC_VERSION;
  if (version !== EXECUTION_SPEC_VERSION) {
    throw Object.assign(new Error(`Plan step ${stepId} has unsupported ExecutionSpec version: ${version}`), {
      code: 'invalid_argument', data: { stepId, version },
    });
  }
  return { nested, src: nested ? { ...raw, ...nested } : (raw ?? {}) };
}

/**
 * Validate and normalize versioned `ExecutionSpec` fields on a Coordinator Plan step.
 * Rejects model-injected freeform `verifyCmd` unless `options.allowCustomVerifyCmd === true`.
 *
 * @param {any} raw
 * @param {string} stepId
 * @param {{ allowCustomVerifyCmd?: boolean, customVerifyProfiles?: Record<string, string> | null, dshHome?: string }} [options]
 */
export function normalizePlanStepExecutionFields(raw, stepId, options = {}) {
  const { nested, src } = extractNestedSpecAndVersion(raw, stepId);
  const verify = validateStepVerifyConfig(src, stepId, options);
  const { cwd, rawInto } = validateStepCwdAndInto(src, stepId, options);
  const worker = validateStepWorkerRuntime(src, stepId);
  const doneMeans = cleanStr(src.doneMeans) || null;
  const needsDefaultWorktree = Boolean(cwd || worker.workerRuntime === 'acp' || verify.verifyProfileId);
  const into = rawInto || (needsDefaultWorktree ? 'new-worktree' : null);

  const optFields = pickDefinedFields({
    workerModel: worker.workerModel, verifyProfileId: verify.verifyProfileId,
    verifyCmd: verify.verifyCmd, cwd, into, doneMeans,
  });
  const baseFields = {
    workerAgent: worker.workerAgent, workerRuntime: worker.workerRuntime, workerLabel: worker.workerLabel, ...optFields,
  };
  const hasSpec = Boolean(nested || worker.workerAgent || worker.workerRuntime === 'acp' || Object.keys(optFields).length > 0);
  return hasSpec ? { ...baseFields, executionSpec: { version: EXECUTION_SPEC_VERSION, ...baseFields } } : baseFields;
}

/**
 * Whether a plan step declares a coding worker or verification policy and MUST
 * route through `executionEngine.submitExecution(spec)`.
 * @param {any} step
 */
export function stepUsesExecutionEngine(step) {
  if (!step || typeof step !== 'object') return false;
  return Boolean(
    step.executionSpec
    || step.workerRuntime === 'acp'
    || step.workerAgent
    || step.verifyProfileId
    || step.verifyCmd
    || step.cwd
    || step.into === 'new-worktree',
  );
}

/**
 * Whether a plan step requires explicit verification evidence before unlocking downstream DAG steps.
 * @param {any} step
 */
export function stepRequiresVerificationEvidence(step) {
  if (!step || typeof step !== 'object') return false;
  return Boolean(
    step.requiresVerification === true
    || step.verifyProfileId
    || step.verifyCmd
    || step.executionSpec?.verifyProfileId
    || step.executionSpec?.verifyCmd,
  );
}

/** @param {any} plan @param {any} liveBot @param {string} sessionId @param {string} resolvedCwd @param {string} stepPrompt @param {number} attemptEpoch */
export function buildStepExecutionSpec(plan, liveBot, sessionId, resolvedCwd, stepPrompt, attemptEpoch) {
  return {
    version: 1,
    dispatchId: plan.dispatchId,
    requestId: `${plan.operationId}:e${attemptEpoch}`,
    botId: liveBot.id,
    parentSessionId: sessionId,
    cwd: resolvedCwd,
    into: plan.into || 'new-worktree',
    prompt: stepPrompt,
    title: `Plan ${plan.stepId}`,
    doneMeans: plan.doneMeans ?? undefined,
    workerAgent: plan.workerAgent ?? undefined,
    workerRuntime: plan.workerRuntime ?? undefined,
    workerModel: plan.workerModel ?? undefined,
    workerLabel: plan.workerLabel ?? undefined,
    verifyProfileId: plan.verifyProfileId ?? undefined,
    verifyCmd: plan.verifyCmd ?? undefined,
    awaitCompletion: true,
  };
}

/** @param {any} execOut @param {any} liveBot */
export function mapExecutionOutputToStepResult(execOut, liveBot) {
  const receipt = execOut.receipt;
  const status = receipt?.state ?? execOut.state ?? (execOut.passed ? 'succeeded' : 'failed');
  const passed = status === 'succeeded' && (receipt?.passed ?? execOut.passed) === true;
  return {
    botId: liveBot.id, status, passed, executionId: execOut.executionId, dispatchId: execOut.dispatchId,
    verifyStatus: receipt?.verifyStatus ?? null, verifyExitCode: receipt?.verifyExitCode ?? null,
    verify: execOut.verify ?? null, receipt: receipt ?? null,
    reply: receipt?.summary || (passed ? `Execution ${execOut.executionId} succeeded.` : ''),
    error: passed ? null : (receipt?.error || 'execution_failed'),
  };
}

/** @param {any} turn @param {any} result */
export function projectWorkerTurn(turn, result) {
  const status = result.status === 'succeeded' ? 'done' : (result.status === 'stopped' ? 'stopped' : 'error');
  const finishedAt = Date.now();
  return {
    ...turn, status, reply: result.reply, error: result.error, executionId: result.executionId,
    dispatchId: result.dispatchId ?? turn.dispatchId, finishedAt,
    ...(turn.startedAt ? { durationMs: Math.max(0, finishedAt - turn.startedAt) } : {}),
  };
}

export const TERMINAL_STEP_STATUSES = new Set(['succeeded', 'failed', 'blocked', 'done', 'quiet', 'error', 'stopped']);
const UNAVAILABLE_BOT_REASONS = new Set(['bot_paused', 'bot_not_found', 'bot_removed', 'workspace_needs_rebind']);

/** @param {any} plan @param {any} res */
export function isStepSucceededForDag(plan, res) {
  if (!res || res.status !== 'succeeded') return false;
  if (res.evidenceSatisfied === false || res.verifyStatus === 'failed') return false;
  if (stepRequiresVerificationEvidence(plan)) {
    return res.verifyStatus === 'passed' || res.evidenceSatisfied === true;
  }
  return true;
}

/** @param {any} res */
export function resolveStepBlockReason(res) {
  if (typeof res?.reason === 'string' && res.reason.trim()) return res.reason.trim();
  if (res?.status === 'stopped') return 'upstream_stopped';
  if (res?.status === 'succeeded') return 'verification_evidence_missing';
  return 'upstream_failed';
}

/** @param {any} plan @param {any} outcome */
export function isPersistedOutcomeSucceeded(plan, outcome) {
  if (!outcome?.terminal) return false;
  const okStatus = outcome.status === 'succeeded' || outcome.status === 'done' || outcome.status === 'quiet';
  if (!okStatus) return false;
  if (outcome.verifyStatus === 'failed') return false;
  if (stepRequiresVerificationEvidence(plan)) return outcome.verifyStatus === 'passed';
  return true;
}

/**
 * Classify remaining non-runnable DAG steps when `active.size === 0` and lock is open.
 * Propagates explicit upstream failure/stop reasons and blocking dependency IDs.
 * @param {Array<any>} remainingSteps
 * @param {Set<string>} blockedIds
 * @param {Set<string>} allStepIds
 * @param {Map<string, string>} blockedReasonById
 */
function classifyBlockedRemaining(remainingSteps, blockedIds, allStepIds, blockedReasonById) {
  /** @type {Map<string, { reason: string, blockedBy: string | null }>} */
  const infoByStepId = new Map();
  const unresolvedIds = new Set(blockedIds);
  let progressed = true;
  while (progressed) {
    progressed = false;
    for (const step of remainingSteps) {
      if (infoByStepId.has(step.stepId)) continue;
      const deps = Array.isArray(step.dependsOn) ? step.dependsOn : [];
      const missingDep = deps.find((/** @type {string} */ d) => !allStepIds.has(d));
      if (missingDep) {
        infoByStepId.set(step.stepId, { reason: 'missing_dependency', blockedBy: missingDep });
        unresolvedIds.add(step.stepId);
        progressed = true;
        continue;
      }
      const blockedDep = deps.find((/** @type {string} */ d) => unresolvedIds.has(d));
      if (blockedDep) {
        const cause = blockedReasonById.get(blockedDep) ?? infoByStepId.get(blockedDep)?.reason ?? 'dependency_blocked';
        const propagated = cause === 'upstream_stopped' || cause === 'upstream_failed' || cause === 'verification_evidence_missing'
          ? cause
          : 'dependency_blocked';
        infoByStepId.set(step.stepId, { reason: propagated, blockedBy: blockedDep });
        unresolvedIds.add(step.stepId);
        progressed = true;
      }
    }
  }
  return remainingSteps.map((step) => {
    const info = infoByStepId.get(step.stepId);
    return {
      stepId: step.stepId,
      botId: step.botId ?? step.bot?.id ?? null,
      operationId: step.operationId,
      reason: info?.reason ?? 'dependency_cycle',
      blockedBy: info?.blockedBy ?? null,
    };
  });
}

/** @param {boolean} stoppedByLock @param {any[]} remainingSteps @param {Set<string>} completedIds @param {any[]} blockedDetails @param {Set<string>} blockedIds @param {Set<string>} allStepIds @param {Map<string, string>} blockedReasonById */
function buildDagOutcome(stoppedByLock, remainingSteps, completedIds, blockedDetails, blockedIds, allStepIds, blockedReasonById) {
  if (stoppedByLock && remainingSteps.length > 0) {
    return { outcome: 'deferred_by_lock', completedIds, remainingSteps, blockedSteps: blockedDetails };
  }
  if (remainingSteps.length === 0 && blockedDetails.length === 0) {
    return { outcome: 'completed', completedIds, remainingSteps: [], blockedSteps: [] };
  }
  const allBlocked = [...blockedDetails, ...classifyBlockedRemaining(remainingSteps, blockedIds, allStepIds, blockedReasonById)];
  const reason = allBlocked.some((b) => UNAVAILABLE_BOT_REASONS.has(b.reason))
    ? 'unavailable_bot'
    : (allBlocked.some((b) => b.reason === 'upstream_stopped') ? 'upstream_stopped'
      : (allBlocked.some((b) => b.reason === 'verification_evidence_missing') ? 'verification_evidence_missing' : 'unsatisfied_dependencies'));
  return { outcome: 'blocked', reason, completedIds, remainingSteps, blockedSteps: allBlocked };
}

/**
 * Execute a bounded DAG with strict 3-state outcome (`completed` | `deferred_by_lock` | `blocked`).
 * NEVER adds non-success terminal states to `completedIds`; downstream steps unlock ONLY when
 * upstream `status === 'succeeded'` and verification evidence requirements are satisfied.
 * @param {Array<any>} stepPlans
 * @param {number} maxConcurrency
 * @param {(plan: any) => Promise<{ status?: string, verifyStatus?: string | null, evidenceSatisfied?: boolean, deferred?: boolean, blocked?: boolean, reason?: string } | void>} runStep
 * @param {{ initialCompletedIds?: Iterable<string>, initialBlockedIds?: Iterable<string>, initialBlockedReasons?: Map<string, string>, shouldStop?: () => boolean }} [options]
 */
export async function runDagBounded(stepPlans, maxConcurrency, runStep, options = {}) {
  const completedIds = new Set(options.initialCompletedIds ?? []);
  const shouldStop = typeof options.shouldStop === 'function' ? options.shouldStop : () => false;
  const blockedIds = new Set(options.initialBlockedIds ?? []);
  /** @type {Map<string, string>} */
  const blockedReasonById = new Map(options.initialBlockedReasons ?? []);
  const allStepIds = new Set([...completedIds, ...blockedIds, ...stepPlans.map((p) => p.stepId)]);
  const pendingQueue = [...stepPlans];
  /** @type {Array<any>} */
  const deferredSteps = [];
  /** @type {Array<{ stepId: string, botId: string | null, operationId: string, reason: string, blockedBy?: string | null, status?: string }>} */
  const blockedDetails = [];
  const active = new Set();
  let stoppedByLock = false;
  /** @type {unknown} */
  let firstError = null;

  /** @param {any} nextPlan @param {any} res */
  const settleStepResult = (nextPlan, res) => {
    if (res?.deferred) {
      stoppedByLock = true;
      deferredSteps.push(nextPlan);
      return;
    }
    if (res?.blocked) {
      const reason = res.reason || 'unavailable_bot';
      blockedIds.add(nextPlan.stepId);
      blockedReasonById.set(nextPlan.stepId, reason);
      blockedDetails.push({
        stepId: nextPlan.stepId,
        botId: nextPlan.botId ?? nextPlan.bot?.id ?? null,
        operationId: nextPlan.operationId,
        status: res.status || 'blocked',
        reason,
      });
      return;
    }
    if (isStepSucceededForDag(nextPlan, res)) {
      completedIds.add(nextPlan.stepId);
      return;
    }
    const reason = resolveStepBlockReason(res);
    const downstreamReason = res?.status === 'stopped'
      ? 'upstream_stopped'
      : (res?.status === 'succeeded' ? 'verification_evidence_missing' : 'upstream_failed');
    blockedIds.add(nextPlan.stepId);
    blockedReasonById.set(nextPlan.stepId, downstreamReason);
    blockedDetails.push({
      stepId: nextPlan.stepId,
      botId: nextPlan.botId ?? nextPlan.bot?.id ?? null,
      operationId: nextPlan.operationId,
      status: res?.status || 'failed',
      reason,
    });
  };

  while (true) {
    if (!firstError && shouldStop()) stoppedByLock = true;
    while (!firstError && !stoppedByLock && active.size < maxConcurrency) {
      if (shouldStop()) { stoppedByLock = true; break; }
      const readyIdx = pendingQueue.findIndex((p) => (p.dependsOn ?? []).every((/** @type {string} */ depId) => completedIds.has(depId)));
      if (readyIdx === -1) break;
      const [nextPlan] = pendingQueue.splice(readyIdx, 1);
      const job = Promise.resolve()
        .then(() => runStep(nextPlan))
        .then((res) => settleStepResult(nextPlan, res))
        .catch((err) => { if (!firstError) firstError = err; })
        .finally(() => { active.delete(job); });
      active.add(job);
    }
    if (firstError) {
      if (active.size > 0) await Promise.allSettled(active);
      throw firstError;
    }
    if (active.size > 0) {
      await Promise.race(active);
      if (shouldStop()) stoppedByLock = true;
      continue;
    }
    break;
  }

  return buildDagOutcome(stoppedByLock, [...deferredSteps, ...pendingQueue], completedIds, blockedDetails, blockedIds, allStepIds, blockedReasonById);
}
