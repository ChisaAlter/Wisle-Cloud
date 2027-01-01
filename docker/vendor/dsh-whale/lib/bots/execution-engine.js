/**
 * Unified Execution Engine for Whale Bots (`submitExecution`).
 * Supports atomic dispatch/requestId idempotency, dual-gate in-flight budget
 * reservation, four-carrier dispatch (`local | cloud | paired-device | ssh`),
 * offline turn parking, and conditional receipt settlement with wake outbox.
 */
import crypto from 'node:crypto';
import { createExecutionAdmission } from './execution-admission.js';
import { createRemoteRecovery } from './remote-recovery.js';
import { formatVerifyCommand, verificationDecision, verificationEvidence } from './verification.js';
import { formatDeliverableChecksSummary, runDeliverableChecks } from './deliverable-checks.js';
import path from 'node:path';
import { BOT_WORKER_MAX_CONCURRENCY } from '../../src/shared/bot-types.js';
import { BOT_WORKER_PRESET_ID } from '../preset.js';
import { resolveWorkerTarget, runAcpWorkerTurn } from './acp-worker-bridge.js';
import {
  createCloudControlBridgeClient,
  executeRemoteCarrierTurn,
  releaseDualGateBudget,
  settleDualGateBudget,
} from './execution-carriers.js';
import {
  isConfirmedPause, parkExecution as parkExecutionRecord,
  reapExpiredParkedExecutions as reapExpiredParked,
  resumeParkedExecution as resumeParked,
} from './execution-parking.js';
import {
  BUILTIN_VERIFY_PROFILES,
  EXECUTION_SPEC_VERSION,
  VALID_INTO_MODES,
  computeSpecDigest,
  resolveVerifyProfileCommand,
  validateExecutionSpec,
} from './execution-spec.js';
import { appendDecisionTsv, botMetaDir, botsRootDir } from './fs-home.js';
import { BOT_OWNER_WORK } from './session-runtime.js';
import { ITEM_LIMITS } from './items-validation.js';
import { createExecutionDelivery, ingestExecutionBrief } from './runtime-live-wiring.js';
import { assertBotLeaseActive, isBotPlacementWritable } from './fencing-guard.js';
import { recordFencedWorkerReceipt, verifyWorkerReceiptLeaseEpoch } from './resident-fencing.js';
import { ACTIVE_EXECUTION_STATES } from './work-store-executions.js';
import {
  createWorktreeRunner,
  formatWorkerOutcomeComment,
  formatWorkerPrompt,
  settleWorkerWorktree,
} from './worktree-runner.js';

export {
  BUILTIN_VERIFY_PROFILES,
  EXECUTION_SPEC_VERSION,
  VALID_INTO_MODES,
  computeSpecDigest,
  resolveVerifyProfileCommand,
  validateExecutionSpec,
};

/** @param {any} settledWorktree @param {any} turn */
function computeTreeDigest(settledWorktree, turn) {
  if (settledWorktree?.treeOid) return `git-tree:${settledWorktree.treeOid}`;
  if (settledWorktree?.candidateOid) return `git-commit:${settledWorktree.candidateOid}`;
  if (settledWorktree?.headSha) return `git-head:${settledWorktree.headSha}`;
  const fallback = JSON.stringify({
    cwd: settledWorktree?.worktreePath ?? null,
    summary: settledWorktree?.summary ?? null,
    reply: String(turn?.reply ?? '').slice(0, 200),
  });
  return `sha256:${crypto.createHash('sha256').update(fallback).digest('hex')}`;
}

/** @param {any} ctx @param {string} taskId @param {Record<string, any>} meta */
function safeRegisterAdmissionTask(ctx, taskId, meta) {
  const admission = ctx?.get?.('desktopTaskAdmission');
  return typeof admission?.registerTask === 'function' ? admission.registerTask(taskId, meta) : null;
}

/** @param {any} ctx @param {string} taskId @param {any} handle */
function safeUnregisterAdmissionTask(ctx, taskId, handle) {
  try {
    if (typeof handle?.unregister === 'function') { handle.unregister(); return; }
    ctx?.get?.('desktopTaskAdmission')?.unregisterTask?.(taskId);
  } catch { /* Best-effort task unregistration. */ }
}

/** @param {any} runtime @param {any} bot @param {any} spec */
function maybeCreateTrackingItem(runtime, bot, spec) {
  if (spec.itemUid) return spec.itemUid;
  if (spec.createTrackingItem !== true || typeof runtime.itemsStore?.add !== 'function') return null;
  try {
    const created = runtime.itemsStore.add({
      ownerBotId: bot.id, chatId: spec.parentSessionId,
      source: { kind: 'chat', title: spec.title || 'worker' },
      title: (spec.title || `Worker · ${spec.cwd ? path.basename(spec.cwd) : spec.machineRef}`).slice(0, 180),
      description: spec.prompt.slice(0, 1000), doneMeans: spec.doneMeans || undefined,
      status: 'working', links: [{ kind: 'dispatch', ref: spec.dispatchId }],
    }, { kind: 'orca', why: 'worker_started' });
    return created?.item?.uid ?? null;
  } catch { return null; }
}

/** @param {any} params */
function maybeAppendSettlementDecision({ homeDir, targetItemUid, bot, spec, receipt, passed, worktree }) {
  if (!targetItemUid || !homeDir) return null;
  const notesParts = [`execution=${receipt.executionId} attempt=${receipt.attempt}`];
  if (worktree?.candidateOid) notesParts.push(`candidate=${worktree.candidateOid}`);
  if (spec.doneMeans) notesParts.push(String(spec.doneMeans).slice(0, 220));
  if (worktree?.retained && worktree.worktreePath) notesParts.push(`worktree=${worktree.worktreePath}`);
  try {
    return appendDecisionTsv(homeDir, targetItemUid, {
      actor: `worker:${spec.dispatchId}`, ...verificationDecision(receipt, passed, spec.dispatchId),
      notes: notesParts.filter(Boolean).join(' | ').slice(0, 300),
    }, { botId: bot.id }).entry;
  } catch { return null; }
}

/** @param {any} itemsStore @param {string | null} itemUid @param {any} payload */
function recordSettledItem(itemsStore, itemUid, payload) {
  if (!itemUid || typeof itemsStore?.recordWorkerReceipt !== 'function') return;
  try { itemsStore.recordWorkerReceipt(itemUid, payload); }
  catch { /* Preserve settlement even if the linked item was closed concurrently. */ }
}

/** @param {any} turn */
function workerStatus(turn) {
  if (turn?.stopped) return 'stopped';
  return turn?.ok === false || turn?.needsYou ? 'failed' : 'succeeded';
}

/** @param {any} turn @param {any} verify @param {any} spec @param {any} [deliverableChecks] */
function evaluateTurnOutcome(turn, verify, spec, deliverableChecks = null) {
  const proof = verificationEvidence(spec, verify);
  const turnOk = workerStatus(turn) === 'succeeded';
  const checksOk = !deliverableChecks || deliverableChecks.status === 'passed';
  const passed = turnOk && ['not_requested', 'passed'].includes(proof.verifyStatus) && checksOk;
  const exitCode = proof.verifyExitCode ?? (passed ? 0 : 1);
  const terminalState = turn?.stopped ? 'stopped' : (passed ? 'succeeded' : 'failed');
  const error = passed
    ? null
    : (!turnOk ? (turn?.error || 'worker_turn_failed') : (!checksOk ? formatDeliverableChecksSummary(deliverableChecks) : `verify_${proof.verifyStatus}(exit=${proof.verifyExitCode})`));
  return { passed, exitCode, terminalState, error };
}

/** @param {any} row @param {any} tracked @param {any} inspection @param {boolean} shouldRetain @param {string} reason */
function buildOrphanWorktreeSummary(row, tracked, inspection, shouldRetain, reason) {
  const info = inspection && typeof inspection === 'object' ? inspection : {};
  return {
    isolated: true, retained: shouldRetain, cleanupPending: !shouldRetain && Boolean(tracked),
    worktreePath: tracked?.worktreePath || row.worktreePath || row.cwd,
    branch: info.branch ?? row.branchName ?? null, headSha: info.headSha ?? null,
    treeOid: info.treeOid ?? null, candidateOid: info.candidateOid ?? null, summary: info.summary ?? reason,
  };
}

/** @param {any} worktree @param {any} deliverableChecks */
function collectSettlementArtifacts(worktree, deliverableChecks) {
  const list = [];
  if (worktree?.worktreePath) list.push(worktree.worktreePath);
  if (Array.isArray(deliverableChecks?.artifacts)) list.push(...deliverableChecks.artifacts);
  return list.length > 0 ? list : undefined;
}

/** @param {any} params @param {number} settledAt @param {string} treeDigest @param {string} summary */
function buildSettlementReceipt(params, settledAt, treeDigest, summary) {
  const { spec, executionId, attemptEpoch, terminalState, passed, exitCode, turn, verify, deliverableChecks = null, worktree, error } = params;
  return Object.freeze({
    version: 1, executionId, dispatchId: spec.dispatchId, attempt: attemptEpoch,
    specDigest: params.specDigest, treeDigest, state: terminalState, passed, exitCode,
    ...verificationEvidence(spec, verify), ...(deliverableChecks ? { deliverableChecks } : {}), workerStatus: workerStatus(turn),
    ...(params.remoteSessionId ? { workerSessionId: params.remoteSessionId, machineRef: spec.machineRef, usage: params.usage ?? null } : {}),
    worktree, summary, error: error ?? null, settledAt,
  });
}

/** @param {any} exec @param {string} parentSessionId */
function activeToolCallId(exec, parentSessionId) {
  if (exec?.agent?.session?.id !== parentSessionId || exec.agent.status !== 'running') return null;
  return exec.rootCallId || exec.callId || null;
}

/** @param {any} deps */
export function createExecutionEngine(deps) {
  const { runtime, maxConcurrency = BOT_WORKER_MAX_CONCURRENCY, customVerifyProfiles = null, deliverWake = null, onError = null } = deps;
  if (!runtime) throw new Error('createExecutionEngine requires runtime');
  /** @type {Set<string>} */
  const inFlightDispatches = new Set();
  const observer = new AbortController();
  /** @type {Map<string, Promise<any>>} */
  const remoteObservers = new Map();

  const resolveBridge = (/** @type {any} */ override) => (
    override ?? deps.controlBridge ?? runtime.controlBridge ?? createCloudControlBridgeClient()
  );

  const resolveRunner = (/** @type {any} */ override) => (
    override ?? deps.worktreeRunner ?? runtime.worktreeRunner
    ?? createWorktreeRunner({ metaRoot: botMetaDir(runtime.dshHome), dshHome: runtime.dshHome, workStore: runtime.workStore })
  );

  /** @param {any} bot */
  const resolveBotHomeDir = (bot) => (runtime.dshHome && bot?.folder ? path.join(botsRootDir(runtime.dshHome), bot.folder) : '');

  const admit = createExecutionAdmission(runtime, maxConcurrency);
  const delivery = createExecutionDelivery(runtime, deliverWake, onError);
  const remote = createRemoteRecovery({
    runtime, bridge: resolveBridge, attach: dispatchRemoteExecution, autoReconnect: deps.autoReconnect,
    inFlight: inFlightDispatches, observers: remoteObservers, signal: observer.signal, onError,
  });

  /** @param {any} params */
  async function launchWorkerChannel({ bot, spec, prepared, workId, taskId, exec, toolOptions, runWorkerTurn }) {
    if (typeof runWorkerTurn === 'function') {
      return {
        ok: true, workerSessionId: `custom-${spec.dispatchId}`,
        activeTarget: { kind: spec.workerRuntime, agentId: spec.workerAgent || 'wisle-core', agentName: spec.workerLabel, model: spec.workerModel },
        runTurn: runWorkerTurn,
      };
    }
    const caller = { bot, sessionId: spec.parentSessionId };
    const target = resolveWorkerTarget(runtime, caller, spec, toolOptions);
    if (!target.ok) return { ok: false, error: target.error };
    if (target.kind === 'acp') {
      return {
        ok: true, workerSessionId: `acp-${spec.dispatchId}`, activeTarget: target,
        /** @param {{ workerPrompt: string, effectiveCwd: string }} args */
        runTurn: ({ workerPrompt, effectiveCwd }) => runAcpWorkerTurn({
          runtime, caller, target, effectiveCwd, workerPrompt, dispatchId: spec.dispatchId, args: spec, exec,
        }),
      };
    }
    const started = await runtime.sessionRuntime.startSideChat(bot.id, {
      title: spec.title || `Worker · ${path.basename(spec.cwd)}`,
      kind: 'worker', origin: 'work', owner: BOT_OWNER_WORK,
      preset: BOT_WORKER_PRESET_ID, cwd: prepared.cwd,
      workId, dispatchId: spec.dispatchId, taskId, parentSessionId: spec.parentSessionId,
    });
    const sessionId = typeof started?.sessionId === 'string' ? started.sessionId.trim() : '';
    if (!started || started.ok === false || !sessionId) {
      return { ok: false, error: `Failed to start worker session: ${String(started?.refusal?.reason || started?.error || started?.code || 'worker_session_unavailable')}` };
    }
    return {
      ok: true, workerSessionId: sessionId, activeTarget: target,
      /** @param {{ workerPrompt: string }} args */
      runTurn: ({ workerPrompt }) => runtime.sessionRuntime.runSingleTurn(sessionId, workerPrompt, {
        botId: bot.id, sourceKind: 'dsh-bots:worker', source: { kind: 'dsh-bots:worker', dispatchId: spec.dispatchId },
      }),
    };
  }

  /** @param {any} params */
  function settleExecution(params) {
    const { bot, spec, executionId, attemptEpoch, expectedState, terminalState, passed, exitCode, turn, verify, deliverableChecks = null, worktree, error } = params;
    const settledAt = Date.now();
    const treeDigest = computeTreeDigest(worktree, turn);
    const summary = String(turn?.reply ?? '').trim();
    const receipt = buildSettlementReceipt(params, settledAt, treeDigest, summary);
    const targetItemUid = maybeCreateTrackingItem(runtime, bot, spec);
    const statusText = [formatWorkerOutcomeComment({
      passed, verify, verifyCmd: formatVerifyCommand(spec.verifyArgv), turn, dispatchId: spec.dispatchId, worktree,
      verifyStatus: receipt.verifyStatus,
    }), formatDeliverableChecksSummary(deliverableChecks)].filter(Boolean).join('\n');
    const text = [statusText, summary].filter(Boolean).join('\n');
    const comment = text.slice(0, ITEM_LIMITS.text);
    const settled = runtime.workStore.settleExecutionConditional({
      dispatchId: spec.dispatchId, attemptEpoch, expectedState: expectedState ?? ACTIVE_EXECUTION_STATES,
      terminalState, treeDigest, receipt, error: error ?? null,
      closeReason: passed ? 'task_gone' : 'start_failed', itemUid: targetItemUid,
      // A group or direct synchronous caller gets its receipt inline. DSH also needs durable acknowledgement.
      wakePayload: spec.awaitCompletion && !spec.inlineCallId ? null : {
        kind: 'worker_settled', executionId, dispatchId: spec.dispatchId, attempt: attemptEpoch,
        state: terminalState, passed, summary: text, receipt, inlineCallId: spec.inlineCallId,
      },
      now: settledAt,
    });
    if (!settled.settled) return { ...settled, receipt: settled.execution?.receipt, decisionEntry: null, itemUid: targetItemUid };
    const decisionEntry = maybeAppendSettlementDecision({
      homeDir: resolveBotHomeDir(bot), targetItemUid, bot, spec, receipt, passed, worktree,
    });
    recordSettledItem(runtime.itemsStore, targetItemUid, {
      dispatchId: spec.dispatchId, executionId, attemptEpoch, deliverySessionId: spec.parentSessionId,
      status: passed ? undefined : 'needs_you', text: comment, receipt,
    });
    runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['workers', 'items', 'chats'] });
    ingestExecutionBrief(runtime, { bot, spec, executionId, attemptEpoch, seq: 4, state: 'final', outcome: passed ? 'succeeded' : terminalState, disposition: passed ? 'completed' : 'needs_you', summary: comment, artifacts: collectSettlementArtifacts(worktree, deliverableChecks) });
    delivery.onSettled(settled.wakeEntry);
    return { ...settled, receipt, treeDigest, decisionEntry, itemUid: targetItemUid };
  }

  /** @param {any} params */
  async function runLocalWorkerLifecycle(params) {
    const { bot, spec, specDigest, executionId, attemptEpoch, prepared, launched, worktreeRunner, admissionTaskId, admissionHandle, reservationId, controlBridge } = params;
    /** @type {any} */
    let worktree = null;
    let worktreeSettled = false;
    const settleWtOnce = async () => {
      if (worktreeSettled) return worktree;
      worktreeSettled = true;
      worktree = await settleWorkerWorktree({
        isolatedWorktree: prepared.isolatedWorktree, keepWorktree: spec.keepWorktree,
        worktreeRunner, dispatchId: spec.dispatchId, effectiveCwd: prepared.cwd, onError: onError ?? undefined,
      });
      return worktree;
    };
    try {
      const result = await launched.runTurn({
        workerPrompt: formatWorkerPrompt(spec, prepared.cwd), effectiveCwd: prepared.cwd,
        dispatchId: spec.dispatchId, sessionId: launched.workerSessionId,
      });
      const turn = result?.needsYou
        ? { ...result, ok: false, error: result.error || result.needsYouSummary || result.reply || 'worker_needs_you' }
        : result;
      let verify = null;
      if (workerStatus(turn) === 'succeeded' && spec.verifyArgv) {
        runtime.workStore.transitionExecutionState({ dispatchId: spec.dispatchId, attemptEpoch, expectedState: 'running', nextState: 'verifying' });
        ingestExecutionBrief(runtime, { bot, spec, executionId, attemptEpoch, seq: 2, state: 'working', summary: `正在验证工作单元 ${spec.dispatchId}（${formatVerifyCommand(spec.verifyArgv)}）` });
        verify = await worktreeRunner.verifyWorkerResult(spec.verifyArgv, { cwd: prepared.cwd });
      }
      const deliverableChecks = (workerStatus(turn) === 'succeeded' && spec.deliverableChecks?.length > 0)
        ? runDeliverableChecks(spec.deliverableChecks, { cwd: prepared.cwd, botHome: resolveBotHomeDir(bot) }) : null;
      const evalRes = evaluateTurnOutcome(turn, verify, spec, deliverableChecks);
      const settledWt = await settleWtOnce();
      const settledRes = settleExecution({
        bot, spec, specDigest, executionId, attemptEpoch, expectedState: ['running', 'verifying'],
        ...evalRes, turn, verify, deliverableChecks, worktree: settledWt,
      });
      await settleDualGateBudget({
        budgetService: runtime.budgetService, controlBridge, spec, executionId, attemptEpoch,
        reservationId, usage: turn?.usage ?? null, passed: evalRes.passed,
      });
      return {
        ok: evalRes.passed, state: evalRes.terminalState, exitCode: evalRes.exitCode, turn, verify,
        worktree: settledWt, receipt: settledRes.receipt, decisionEntry: settledRes.decisionEntry,
        itemUid: settledRes.itemUid, executionId, dispatchId: spec.dispatchId, attemptEpoch, sessionId: launched.workerSessionId,
      };
    } catch (err) {
      const msg = String(/** @type {any} */ (err)?.message ?? err);
      onError?.('execution_engine:lifecycle', err, { dispatchId: spec.dispatchId, executionId });
      const settledWt = await settleWtOnce();
      const settledRes = settleExecution({
        bot, spec, specDigest, executionId, attemptEpoch, expectedState: ['running', 'verifying'],
        terminalState: 'failed', passed: false, exitCode: 1,
        turn: { ok: false, error: msg }, verify: null, worktree: settledWt, error: msg,
      });
      await releaseDualGateBudget({ budgetService: runtime.budgetService, controlBridge, spec, reservationId, reason: 'worker_exception' });
      return {
        ok: false, state: 'failed', exitCode: 1, error: msg, worktree: settledWt,
        receipt: settledRes.receipt, decisionEntry: settledRes.decisionEntry,
        itemUid: settledRes.itemUid, executionId, dispatchId: spec.dispatchId, attemptEpoch, sessionId: launched.workerSessionId,
      };
    } finally {
      if (!worktreeSettled && prepared.isolatedWorktree) {
        await settleWtOnce().catch((/** @type {unknown} */ e) => onError?.('execution_engine:cleanup', e, { dispatchId: spec.dispatchId }));
      }
      safeUnregisterAdmissionTask(runtime.ctx, admissionTaskId, admissionHandle);
      inFlightDispatches.delete(spec.dispatchId);
    }
  }

  /** @param {any} params */
  async function runRemoteCarrierLifecycle(params) {
    const { bot, spec, specDigest, executionId, attemptEpoch, safeCwd, controlBridge, admissionTaskId, admissionHandle, reservationId } = params;
    const expectedState = ['preparing', 'running', 'verifying'];
    const { signal } = observer;
    let sessionId = params.sessionId ?? null;
    try {
      const remoteRes = await executeRemoteCarrierTurn({
        spec, controlBridge, localWorkspaceRoot: safeCwd, dshHome: runtime.dshHome,
        initial: params.initial, signal, sessionId,
        onAccepted: (ack) => {
          if (signal.aborted) return;
          sessionId = ack.sessionId;
          const updated = runtime.workStore.transitionExecutionState({
            dispatchId: spec.dispatchId, attemptEpoch, expectedState: 'preparing', nextState: 'running',
            patch: { workerSessionId: sessionId, cwd: safeCwd, isolatedWorktree: false },
          });
          if (!updated.updated) {
            if (updated.execution?.workerSessionId === sessionId) params.accepted?.(sessionId);
            return;
          }
          safeLinkStartedWorker(spec, bot);
          ingestExecutionBrief(runtime, { bot, spec, executionId, attemptEpoch, seq: 1, state: 'working', summary: `远程工作单元 ${spec.dispatchId} 已被 ${spec.machineRef} 接受` });
          runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['workers', 'items', 'chats'] });
          params.accepted?.(sessionId);
        },
        onVerifying: () => {
          if (signal.aborted || !spec.verifyArgv?.length) return;
          runtime.workStore.transitionExecutionState({
            dispatchId: spec.dispatchId, attemptEpoch, expectedState: ['preparing', 'running'], nextState: 'verifying',
          });
          ingestExecutionBrief(runtime, { bot, spec, executionId, attemptEpoch, seq: 2, state: 'working', summary: `正在验证远程工作单元 ${spec.dispatchId}` });
        },
      });
      if (signal.aborted) return { detached: true };
      if (remoteRes.parked) {
        const parked = parkExecutionRecord({
          workStore: runtime.workStore, eventBus: runtime.eventBus,
          dispatchId: spec.dispatchId, attemptEpoch, expectedState,
          checkpoint: remoteRes.checkpoint ?? null, parkedReason: remoteRes.parkedReason || 'node_offline',
          deadlineMs: spec.parkDeadlineMs,
        });
        if (!parked.parked) return { detached: true };
        remote.schedule(spec.dispatchId);
        const description = isConfirmedPause(parked.execution) ? 'paused' : 'awaiting status';
        ingestExecutionBrief(runtime, { bot, spec, executionId, attemptEpoch, seq: 3, state: 'needs_you', decisionId: `parked:${spec.dispatchId}:${attemptEpoch}`, disposition: 'parked', summary: `远程执行 ${spec.dispatchId} ${description}（${remoteRes.parkedReason || '节点离线'}）` });
        return {
          ok: true, parked: true, state: 'parked', exitCode: null,
          parkedReason: remoteRes.parkedReason || 'node_offline', deadline: parked.deadline,
          executionId, dispatchId: spec.dispatchId, attemptEpoch, sessionId,
        };
      }
      const evalRes = evaluateTurnOutcome(remoteRes.turn, remoteRes.verify, spec);
      const settledRes = settleExecution({
        bot, spec, specDigest, executionId, attemptEpoch, expectedState,
        ...evalRes, remoteSessionId: sessionId, usage: remoteRes.usage, turn: remoteRes.turn, verify: remoteRes.verify, worktree: remoteRes.worktree,
      });
      if (settledRes.settled) await settleDualGateBudget({
        budgetService: runtime.budgetService, controlBridge, spec, executionId, attemptEpoch,
        reservationId, usage: remoteRes.usage ?? null, passed: evalRes.passed,
      });
      return {
        ok: evalRes.passed, state: evalRes.terminalState, exitCode: evalRes.exitCode,
        code: remoteRes.code ?? undefined, diffVerdict: remoteRes.diffVerdict ?? undefined,
        turn: remoteRes.turn, verify: remoteRes.verify, worktree: remoteRes.worktree,
        receipt: settledRes.receipt, decisionEntry: settledRes.decisionEntry,
        itemUid: settledRes.itemUid, executionId, dispatchId: spec.dispatchId, attemptEpoch,
        sessionId,
      };
    } catch (err) {
      if (signal.aborted) return { detached: true };
      const msg = String(/** @type {any} */ (err)?.message ?? err);
      onError?.('execution_engine:remote', err, { dispatchId: spec.dispatchId, executionId });
      const settledRes = settleExecution({
        bot, spec, specDigest, executionId, attemptEpoch, expectedState,
        terminalState: 'failed', passed: false, exitCode: 1,
        turn: { ok: false, error: msg }, verify: null, worktree: null, error: msg,
      });
      if (settledRes.settled) await releaseDualGateBudget({ budgetService: runtime.budgetService, controlBridge, spec, reservationId, reason: 'remote_exception' });
      return {
        ok: false, state: 'failed', exitCode: 1, error: msg,
        receipt: settledRes.receipt, decisionEntry: settledRes.decisionEntry,
        itemUid: settledRes.itemUid, executionId, dispatchId: spec.dispatchId, attemptEpoch,
        sessionId,
      };
    } finally {
      safeUnregisterAdmissionTask(runtime.ctx, admissionTaskId, admissionHandle);
      remoteObservers.delete(spec.dispatchId);
      inFlightDispatches.delete(spec.dispatchId);
    }
  }

  /** @param {any} params */
  async function prepareAndLaunchLocal(params) {
    const { bot, spec, specDigest, executionId, attemptEpoch, work, safeCwd, worktreeRunner, options, admissionTaskId, reservationId, controlBridge } = params;
    /** @type {any} */
    let admissionHandle = null;
    /** @type {any} */
    let prepared = null;
    const abortFail = async (/** @type {string} */ errMsg) => {
      if (prepared?.isolatedWorktree) {
        await worktreeRunner.cleanupWorktree(spec.dispatchId).catch((/** @type {unknown} */ e) => onError?.('execution_engine:rollback', e, { dispatchId: spec.dispatchId }));
      }
      safeUnregisterAdmissionTask(runtime.ctx, admissionTaskId, admissionHandle);
      // A launch rejection is returned inline even for background tool calls.
      const inlineCallId = activeToolCallId(options.exec, spec.parentSessionId);
      settleExecution({
        bot, spec: { ...spec, inlineCallId }, specDigest, executionId, attemptEpoch,
        expectedState: ['queued', 'preparing', 'running', 'verifying'],
        terminalState: 'failed', passed: false, exitCode: 1,
        turn: { ok: false, error: errMsg }, verify: null,
        worktree: prepared ? { isolated: prepared.isolatedWorktree, retained: false, cleaned: true, worktreePath: prepared.cwd } : null,
        error: errMsg,
      });
      await releaseDualGateBudget({ budgetService: runtime.budgetService, controlBridge, spec, reservationId, reason: 'launch_failed' });
    };
    try {
      admissionHandle = safeRegisterAdmissionTask(runtime.ctx, admissionTaskId, {
        kind: 'bot-worker', label: spec.title || `Worker · ${path.basename(safeCwd)}`,
        detail: `${bot.name} (${spec.workerLabel})`, owner: bot.id,
      });
      runtime.workStore.transitionExecutionState({ dispatchId: spec.dispatchId, attemptEpoch, expectedState: 'queued', nextState: 'preparing' });
      prepared = await worktreeRunner.prepareWorkerCwd({
        botId: bot.id, cwd: safeCwd, dispatchId: spec.dispatchId, executionId,
        useWorktree: spec.useWorktree, into: spec.into, baseRef: spec.baseRef || undefined,
        branchName: spec.branchName || undefined, skipQuotaCheck: true,
      });
      const launched = await launchWorkerChannel({
        bot, spec, prepared, workId: work.id, taskId: work.taskId,
        exec: options.exec, toolOptions: options.toolOptions, runWorkerTurn: options.runWorkerTurn,
      });
      if (!launched.ok) throw Object.assign(new Error(launched.error || 'worker_launch_failed'), { code: 'worker_launch_failed' });
      return { admissionHandle, prepared, launched };
    } catch (err) {
      await abortFail(String(/** @type {any} */ (err)?.message ?? err));
      throw err;
    }
  }

  /** @param {any} params */
  function formatSubmitResponse({ spec, specDigest, executionId, attemptEpoch, work, prepared, launched, outcome, reservationId }) {
    const base = {
      ok: true, idempotent: false, executionId, dispatchId: spec.dispatchId,
      requestId: spec.requestId ?? null, attemptEpoch, specDigest, work,
      machineKind: spec.machineKind, machineId: spec.machineId ?? null, machineSize: spec.machineSize ?? null,
      intoMode: spec.into, budgetReservationId: reservationId ?? null,
      sessionId: launched.workerSessionId, preset: BOT_WORKER_PRESET_ID,
      workerRuntime: launched.activeTarget.kind, workerAgent: launched.activeTarget.agentId,
      workerAgentName: launched.activeTarget.agentName, workerModel: launched.activeTarget.model,
      cwd: prepared.cwd, isolatedWorktree: prepared.isolatedWorktree, branchName: prepared.branchName ?? null,
    };
    if (!outcome) {
      if (spec.into === 'report') return base;
      const policy = spec.keepWorktree === true ? 'keep' : (spec.keepWorktree === false ? 'discard' : 'keep-if-changed');
      return { ...base, worktreeRetentionPolicy: policy };
    }
    if (outcome.parked) {
      return { ...base, parked: true, state: 'parked', parkedReason: outcome.parkedReason, deadline: outcome.deadline };
    }
    const wt = outcome.worktree ?? null;
    return {
      ...base, worktreeRetained: Boolean(wt?.retained), worktreePath: wt?.retained ? wt.worktreePath : null,
      worktree: wt, completed: true, state: outcome.state, passed: outcome.ok, exitCode: outcome.exitCode,
      ...(outcome.code ? { code: outcome.code } : {}),
      ...(outcome.diffVerdict ? { diffVerdict: outcome.diffVerdict } : {}),
      verify: outcome.verify ?? null, receipt: outcome.receipt, decisionEntry: outcome.decisionEntry ?? null,
    };
  }

  /** @param {any} reserved */
  function formatIdempotentSubmitResponse(reserved) {
    const ex = reserved.execution;
    return {
      ok: true, idempotent: true, executionId: ex.executionId, dispatchId: ex.dispatchId,
      requestId: ex.requestId ?? null, attemptEpoch: ex.attemptEpoch, specDigest: ex.specDigest,
      machineKind: ex.machineKind, machineId: ex.machineId, machineSize: ex.machineSize,
      intoMode: ex.intoMode, budgetReservationId: ex.budgetReservationId,
      execution: ex, work: reserved.work, cwd: ex.cwd,
      isolatedWorktree: ex.isolatedWorktree, receipt: ex.receipt ?? null,
    };
  }

  /** @param {any} spec @param {any} bot */
  function safeLinkStartedWorker(spec, bot) {
    if (!spec.itemUid || typeof runtime.itemsStore?.linkStartedWorker !== 'function') return;
    try { runtime.itemsStore.linkStartedWorker(spec.itemUid, spec.dispatchId, { chatId: spec.parentSessionId, botId: bot.id }); }
    catch { /* Item may already be linked or closed. */ }
  }

  /** @param {any} params */
  async function dispatchRemoteExecution(params) {
    const { bot, spec, specDigest, executionId, attemptEpoch, work, safeCwd, admissionTaskId, awaitCompletion } = params;
    const admissionHandle = safeRegisterAdmissionTask(runtime.ctx, admissionTaskId, {
      kind: 'bot-worker', label: spec.title || `远程工作单元 · ${spec.machineKind}`,
      detail: `${bot.name} (${spec.machineRef || spec.machineKind})`, owner: bot.id,
    });
    if (!params.initial) runtime.workStore.transitionExecutionState({
      dispatchId: spec.dispatchId, attemptEpoch, expectedState: 'queued', nextState: 'preparing',
    });
    const prepared = { cwd: safeCwd, isolatedWorktree: false, branchName: null };
    const launched = {
      workerSessionId: params.sessionId ?? null,
      activeTarget: { kind: spec.machineKind, agentId: spec.machineRef, agentName: spec.machineRef, model: spec.workerModel },
    };
    /** @type {(id: string) => void} */
    let accepted;
    const admitted = new Promise(resolve => {
      accepted = id => { launched.workerSessionId = id; resolve(null); };
    });
    const lifecycle = runRemoteCarrierLifecycle({
      ...params, admissionHandle,
      accepted: (/** @type {string} */ id) => accepted(id),
    });
    remoteObservers.set(spec.dispatchId, lifecycle);
    lifecycle.catch((err) => onError?.('execution_engine:remote-async', err, { dispatchId: spec.dispatchId }));
    const outcome = await (awaitCompletion ? lifecycle : Promise.race([admitted, lifecycle]));
    if (outcome?.detached) return { ok: false, detached: true, dispatchId: spec.dispatchId };
    const response = formatSubmitResponse({ spec, specDigest, executionId, attemptEpoch, work, prepared, launched, outcome, reservationId: params.reservationId });
    if (!outcome) return { ...response, state: 'running' };
    if (!awaitCompletion && outcome.ok === false && !launched.workerSessionId) {
      return { ...response, ok: false, error: outcome.receipt?.error || outcome.error };
    }
    return response;
  }

  /** @param {any} params */
  async function dispatchLocalExecution({ bot, spec, specDigest, executionId, attemptEpoch, work, safeCwd, worktreeRunner, options, admissionTaskId, reservationId, controlBridge, awaitCompletion }) {
    let launchedBundle;
    try {
      launchedBundle = await prepareAndLaunchLocal({
        bot, spec, specDigest, executionId, attemptEpoch, work, safeCwd, worktreeRunner,
        options, admissionTaskId, reservationId, controlBridge,
      });
    } catch (err) {
      inFlightDispatches.delete(spec.dispatchId);
      throw err;
    }
    const { admissionHandle, prepared, launched } = launchedBundle;
    runtime.workStore.transitionExecutionState({
      dispatchId: spec.dispatchId, attemptEpoch, expectedState: 'preparing', nextState: 'running',
      patch: {
        workerSessionId: launched.workerSessionId, cwd: prepared.cwd, isolatedWorktree: prepared.isolatedWorktree,
        repoRoot: prepared.repoRoot, worktreePath: prepared.worktreePath, branchName: prepared.branchName, baseSha: prepared.baseSha,
      },
    });
    safeLinkStartedWorker(spec, bot);
    ingestExecutionBrief(runtime, { bot, spec, executionId, attemptEpoch, seq: 1, state: 'working', summary: `工作单元 ${spec.dispatchId} 正在 ${prepared.cwd} 中运行` });
    runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['workers', 'items', 'chats'] });

    const lifecycle = runLocalWorkerLifecycle({
      bot, spec, specDigest, executionId, attemptEpoch, prepared, launched, worktreeRunner,
      admissionTaskId, admissionHandle, reservationId, controlBridge,
    });
    if (awaitCompletion) {
      const outcome = await lifecycle;
      return formatSubmitResponse({ spec, specDigest, executionId, attemptEpoch, work, prepared, launched, outcome, reservationId });
    }
    lifecycle.then(undefined, (err) => onError?.('execution_engine:async', err, { dispatchId: spec.dispatchId }));
    return formatSubmitResponse({ spec, specDigest, executionId, attemptEpoch, work, prepared, launched, outcome: null, reservationId });
  }

  /** @param {string} botId @param {unknown} rawEpoch */
  function resolveBoundLeaseEpoch(botId, rawEpoch) {
    const activeFence = assertBotLeaseActive(runtime.db, botId, /** @type {any} */ (rawEpoch));
    const parsed = Number(rawEpoch);
    return Number.isInteger(parsed) && parsed >= 1 ? parsed : (activeFence?.leaseEpoch ?? 1);
  }

  /**
   * Single execution submission entry point across all four machine carriers.
   * @param {any} rawSpec
   * @param {Record<string, any>} [options]
   */
  async function submitExecution(rawSpec, options = {}) {
    const { spec, specDigest } = validateExecutionSpec(rawSpec, {
      allowCustomVerifyCmd: options.allowCustomVerifyCmd === true, customVerifyProfiles,
    });
    const awaitCompletion = options.awaitCompletion === true || rawSpec?.awaitCompletion === true;
    const bot = runtime.botsStore?.getBot?.(spec.botId);
    if (!bot) throw Object.assign(new Error(`Bot not found: ${spec.botId}`), { code: 'bot_not_found' });
    const boundLeaseEpoch = resolveBoundLeaseEpoch(spec.botId, options.leaseEpoch ?? rawSpec?.leaseEpoch);
    const requestedWithEpoch = {
      ...spec,
      leaseEpoch: boundLeaseEpoch,
      createTrackingItem: Boolean(options.createTrackingItem ?? rawSpec?.createTrackingItem),
      awaitCompletion,
      inlineCallId: awaitCompletion ? activeToolCallId(options.exec, spec.parentSessionId) : null,
    };

    const worktreeRunner = spec.into === 'report' ? null : resolveRunner(options.worktreeRunner);
    const controlBridge = resolveBridge(options.controlBridge);
    const isRemote = spec.machineKind !== 'local';
    const safeCwd = !isRemote || (spec.machineKind === 'cloud' && spec.into !== 'report')
      ? worktreeRunner.validateWorkerCwd(spec.cwd) : spec.cwd;

    const reserved = await admit(requestedWithEpoch, specDigest, safeCwd, controlBridge);
    if (reserved.idempotent) return { ...formatIdempotentSubmitResponse(reserved), leaseEpoch: boundLeaseEpoch };
    const { execution, work, spec: fullSpec } = reserved;
    const dispatchArgs = {
      bot, spec: { ...fullSpec, leaseEpoch: boundLeaseEpoch }, specDigest, executionId: execution.executionId, attemptEpoch: execution.attemptEpoch,
      work, safeCwd, worktreeRunner, options, controlBridge, admissionTaskId: `bot-exec:${spec.dispatchId}`,
      reservationId: execution.budgetReservationId, awaitCompletion,
    };
    inFlightDispatches.add(spec.dispatchId);
    const submitted = await (isRemote ? dispatchRemoteExecution(dispatchArgs) : dispatchLocalExecution(dispatchArgs));
    return submitted && typeof submitted === 'object' ? { ...submitted, leaseEpoch: boundLeaseEpoch } : submitted;
  }

  /** @param {any} row @param {any} worktreeRunner @param {string} reason */
  async function reconcileOrphanWorktree(row, worktreeRunner, reason) {
    const tracked = runtime.workStore?.getWorktreeRecord?.(row.dispatchId) ?? null;
    if (!row.isolatedWorktree && !tracked) return null;
    const inspectFn = worktreeRunner?.inspectWorktreeChanges;
    const inspection = typeof inspectFn === 'function'
      ? await inspectFn(row.dispatchId).catch(() => ({ exists: false, hasChanges: false, inspectionError: reason }))
      : { exists: false, hasChanges: false, inspectionError: null };
    const shouldRetain = Boolean(inspection.hasChanges || (inspection.inspectionError && inspection.exists));
    if (shouldRetain) worktreeRunner?.markWorktreeRetained?.(row.dispatchId);
    else if (tracked) runtime.workStore?.markWorktreeCleanupPending?.(row.dispatchId, reason);
    return buildOrphanWorktreeSummary(row, tracked, inspection, shouldRetain, reason);
  }

  /** @param {any} row @param {any} receipt @param {string} reason */
  function interruptedWake(row, receipt, reason) {
    // The coordinator resumes its own DAG and projects this receipt onto the original message.
    if (runtime.groupsStore?.getWorkerOperation?.(row.dispatchId)) return null;
    return {
      kind: 'worker_settled', executionId: row.executionId, dispatchId: row.dispatchId, attempt: row.attemptEpoch,
      state: 'failed', passed: false, recovered: true, reason, summary: `工作单元 ${row.dispatchId} 已中断，请查看详情或重试。`, receipt,
    };
  }

  /** @param {{ now?: number, reason?: string }} [recoveryOpts] */
  async function recoverOrphanedExecutions(recoveryOpts = {}) {
    const workStore = runtime.workStore;
    if (!workStore || typeof workStore.listExecutions !== 'function') {
      return { ok: true, recoveredCount: 0, recoveredDispatchIds: [], skippedInFlight: 0 };
    }
    const now = Number.isFinite(recoveryOpts.now) ? Number(recoveryOpts.now) : Date.now();
    const reason = typeof recoveryOpts.reason === 'string' && recoveryOpts.reason.trim() ? recoveryOpts.reason.trim() : 'host_restarted';
    const active = workStore.listExecutions({ activeOnly: true, includeParked: true, limit: 500 });
    const worktreeRunner = resolveRunner(null);
    /** @type {string[]} */
    const recoveredDispatchIds = [];
    /** @type {Set<string>} */
    const affectedBots = new Set();
    let skippedInFlight = 0;

    for (const row of active) {
      if (!isBotPlacementWritable(runtime.db, row.botId).allowed) continue;
      if (inFlightDispatches.has(row.dispatchId)) { skippedInFlight += 1; continue; }
      if (row.machineKind !== 'local') {
        // Do not block local startup on a node or on model inference.
        void remote.reconnect(row.dispatchId).catch(error => onError?.('remote_recovery', error));
        continue;
      }
      if (row.state === 'parked') continue;
      const worktree = await reconcileOrphanWorktree(row, worktreeRunner, reason);
      const treeDigest = computeTreeDigest(worktree, { ok: false, error: reason });
      const receipt = Object.freeze({
        version: 1, executionId: row.executionId, dispatchId: row.dispatchId, attempt: row.attemptEpoch,
        specDigest: row.specDigest, treeDigest, state: 'failed', passed: false, exitCode: 1,
        ...verificationEvidence(row.spec, null), worktree, error: reason, recovered: true, settledAt: now,
      });
      const settled = workStore.settleExecutionConditional({
        dispatchId: row.dispatchId, attemptEpoch: row.attemptEpoch, expectedState: ACTIVE_EXECUTION_STATES,
        terminalState: 'failed', treeDigest, receipt, error: reason, closeReason: 'task_gone', itemUid: row.itemUid,
        wakePayload: interruptedWake(row, receipt, reason),
        now,
      });
      if (settled.settled) {
        recoveredDispatchIds.push(row.dispatchId);
        affectedBots.add(row.botId);
        runtime.budgetService?.releaseDispatchBudget?.({ dispatchId: row.dispatchId, at: now });
        recordSettledItem(runtime.itemsStore, row.itemUid, {
          dispatchId: row.dispatchId, executionId: row.executionId, attemptEpoch: row.attemptEpoch, deliverySessionId: row.parentSessionId,
          status: 'needs_you', text: `工作单元 \`${row.dispatchId}\` 已中断，请查看详情或重试。`, receipt,
        });
      }
    }
    if (affectedBots.size > 0) {
      runtime.eventBus?.emit?.({ botIds: [...affectedBots], kinds: ['workers', 'items', 'chats'] });
    }
    return { ok: true, recoveredCount: recoveredDispatchIds.length, recoveredDispatchIds, skippedInFlight };
  }

  /** Report active executions for `botsTaskControl.inspect()`. */
  function inspectActiveExecutions() {
    const active = runtime.workStore?.listExecutions?.({ activeOnly: true, includeParked: true, limit: 200 }) ?? [];
    return active.map((/** @type {any} */ row) => ({
      kind: 'bot-worker', id: `bot-exec:${row.dispatchId}`, executionId: row.executionId,
      dispatchId: row.dispatchId, botId: row.botId, state: row.state,
      machineKind: row.machineKind, detail: `${row.state} (${row.cwd || row.machineId})`,
    }));
  }

  return {
    submitExecution,
    drainWakeOutbox: delivery.drainWakeOutbox,
    onSessionEvent: delivery.onSessionEvent,
    recoverOrphanedExecutions,
    reconnectRemoteExecution: remote.reconnect,
    stopRemoteExecution: remote.stop,
    detach: () => observer.abort(),
    inspectActiveExecutions,
    parkExecution: (/** @type {any} */ params) => parkExecutionRecord({ workStore: runtime.workStore, eventBus: runtime.eventBus, ...params }),
    resumeParkedExecution: (/** @type {any} */ params) => !params.onResume
      ? remote.reconnect(params.dispatchId, params)
      : resumeParked({
      workStore: runtime.workStore, budgetService: runtime.budgetService, itemsStore: runtime.itemsStore,
      eventBus: runtime.eventBus, controlBridge: resolveBridge(params?.controlBridge), ...params,
    }),
    reapExpiredParkedExecutions: (/** @type {any} */ params = {}) => reapExpiredParked({
      workStore: runtime.workStore, budgetService: runtime.budgetService, itemsStore: runtime.itemsStore,
      eventBus: runtime.eventBus, controlBridge: resolveBridge(params?.controlBridge), ...params,
    }),
    /** @param {{ dispatchId: string, botId: string, leaseEpoch: number, outcome: string, result?: any, now?: number }} payload */
    submitWorkerReceipt: (payload) => recordFencedWorkerReceipt(runtime.db, payload, payload?.now),
    /** @param {any} params */
    settleExecutionConditional: (params) => {
      if (runtime.db && params?.leaseEpoch !== undefined) {
        const targetBotId = params.botId || runtime.workStore?.getExecutionByDispatch?.(params.dispatchId)?.botId;
        if (targetBotId) {
          verifyWorkerReceiptLeaseEpoch(runtime.db, {
            dispatchId: String(params.dispatchId ?? ''),
            botId: String(targetBotId),
            leaseEpoch: Number(params.leaseEpoch),
            outcome: String(params.terminalState ?? 'settled'),
          });
        }
      }
      return runtime.workStore.settleExecutionConditional(params);
    },
    getExecutionByDispatch: (/** @type {string} */ dispatchId) => runtime.workStore.getExecutionByDispatch(dispatchId),
    listExecutions: (/** @type {any} */ opts) => runtime.workStore.listExecutions(opts),
  };
}
