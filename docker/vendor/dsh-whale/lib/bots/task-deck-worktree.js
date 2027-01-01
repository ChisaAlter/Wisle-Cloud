/**
 * Task detail enrichment and subagent Git worktree CAS diff/merge/discard bridge
 * (`inspectSubagentWorktreeDiff`, `mergeSubagentWorktree`, `discardSubagentWorktree`)
 * composed into `task-deck-service.js`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { assertBotLeaseActive } from './fencing-guard.js';
import { readCordisService } from './cordis-service.js';
import { detectGitRepository } from './worktree-runner.js';
import { firstTrimmed, makeTaggedError, trimmedStr } from './schedules-timing.js';
import { excerptPromptTitle } from './work-store-helpers.js';
import {
  inferRepoRootFromSubagentWorktreePath,
  isAllowedIsolatedWorktreePath,
  managedWorktreeRoots,
  resolveCanonicalPath,
} from './worktree-boundary.js';

/** @param {any} ctx @param {string} workspacePath */
function findRegisteredWorkspaceName(ctx, workspacePath) {
  try {
    const reg = readCordisService(ctx, 'workspaceRegistry');
    const list = reg && typeof reg.list === 'function' ? reg.list() : [];
    const match = list.find((/** @type {any} */ w) => w && w.path === workspacePath);
    return trimmedStr(match?.name) || null;
  } catch {
    return null;
  }
}

/** @param {any} bot @param {any} ctx */
export function resolveBotWorkspaceInfo(bot, ctx) {
  const b = bot || {};
  const handed = Array.isArray(b.handedPairedWorkspaces) ? b.handedPairedWorkspaces : [];
  const lastHanded = handed.length > 0 ? handed[handed.length - 1]?.worktreeId : '';
  const workspacePath = firstTrimmed(b.workspacePath, b.cwd, lastHanded) || null;
  const registeredName = workspacePath ? findRegisteredWorkspaceName(ctx, workspacePath) : null;
  return {
    projectId: b.projectId ?? null,
    path: workspacePath,
    name: registeredName || (workspacePath ? path.basename(workspacePath) : null),
  };
}

/** @param {any} ws @param {string | null} botId @param {string} taskId */
function findExecutionRecord(ws, botId, taskId) {
  const direct = (ws.getExecutionByDispatch && ws.getExecutionByDispatch(taskId))
    || (ws.getExecutionById && ws.getExecutionById(taskId))
    || null;
  if (direct) return direct;
  if (typeof ws.listExecutions !== 'function') return null;
  const list = ws.listExecutions({ ...(botId ? { botId } : {}), limit: 100 });
  return list.find((/** @type {any} */ e) => e && e.workerSessionId === taskId) || null;
}

/** @param {any} runtime @param {string | null} botId @param {string} taskId */
function lookupExecutionForTask(runtime, botId, taskId) {
  const ws = runtime.workStore;
  if (!ws || !taskId) return { execRec: null, workRec: null, worktreeRec: null };
  const execRec = findExecutionRecord(ws, botId, taskId);
  if (execRec && botId && execRec.botId && execRec.botId !== botId) {
    return { execRec: null, workRec: null, worktreeRec: null };
  }
  const dispatchId = (execRec && execRec.dispatchId) || taskId;
  const workRec = (ws.getWorkByDispatch && ws.getWorkByDispatch(dispatchId))
    || (ws.getWorkById && ws.getWorkById(taskId))
    || null;
  const rawWt = ws.getWorktreeRecord ? ws.getWorktreeRecord(dispatchId) : null;
  const worktreeRec = rawWt && (!botId || !rawWt.botId || rawWt.botId === botId) ? rawWt : null;
  return { execRec, workRec, worktreeRec };
}

/** @param {any} runtime @param {string | null} botId @param {string} taskId */
function lookupDelegationLink(runtime, botId, taskId) {
  if (!taskId || !(runtime?.delegationLinks instanceof Map)) return null;
  const rec = runtime.delegationLinks.get(taskId) ?? runtime.delegationLinks.get(`call:${taskId}`) ?? null;
  if (!rec || typeof rec !== 'object') return null;
  if (botId && rec.botId && rec.botId !== botId) return null;
  return rec;
}

/** @param {any} runtime @param {string} taskId */
function inspectLiveAgentContext(runtime, taskId) {
  if (!taskId) return { cwd: null, parentSessionId: null, running: false };
  try {
    const agents = readCordisService(runtime?.ctx, 'agents');
    const agent = agents && typeof agents.get === 'function' ? agents.get(taskId) : null;
    if (!agent) return { cwd: null, parentSessionId: null, running: false };
    const header = (agent.session && agent.session.header) || {};
    return {
      cwd: firstTrimmed(agent.cwd, header.cwd) || null,
      parentSessionId: firstTrimmed(header.parentSession, header.parentSessionId) || null,
      running: agent.status === 'running',
    };
  } catch {
    return { cwd: null, parentSessionId: null, running: false };
  }
}

/** @param {any} agg @param {string} rootId @param {Set<string>} runIds */
function collectFactsForRoot(agg, rootId, runIds) {
  const settled = typeof agg.getRawSettledFacts === 'function' ? agg.getRawSettledFacts(rootId) : [];
  const pendingBatch = typeof agg.getPendingBatch === 'function' ? agg.getPendingBatch(rootId) : null;
  const pending = pendingBatch && Array.isArray(pendingBatch.facts) ? pendingBatch.facts : [];
  return [...settled, ...pending].filter((f) => runIds.has(String(f.runId)) || runIds.has(String(f.rootRunId)));
}

/** @param {any} runtime @param {string[]} rootIds @param {Set<string>} runIds */
function collectBriefSummary(runtime, rootIds, runIds) {
  const agg = runtime.briefAggregator;
  if (!agg) return { latestStepSummary: null, latest: null, steps: [], openDecisions: [] };
  /** @type {any[]} */ const facts = [];
  /** @type {any[]} */ const openDecisions = [];
  const seenDecisions = new Set();
  for (const rootId of [...new Set(rootIds.filter(Boolean))]) {
    facts.push(...collectFactsForRoot(agg, rootId, runIds));
    const open = typeof agg.getOpenDecisions === 'function' ? agg.getOpenDecisions(rootId) : [];
    for (const d of open) {
      const match = runIds.has(String(d.runId)) || runIds.has(String(d.rootRunId));
      if (match && !seenDecisions.has(d.decisionId)) {
        seenDecisions.add(d.decisionId);
        openDecisions.push(d);
      }
    }
  }
  facts.sort((a, b) => (Number(a.acceptedAt || 0) - Number(b.acceptedAt || 0)) || (Number(a.seq || 0) - Number(b.seq || 0)));
  const latest = facts.length > 0 ? facts[facts.length - 1] : null;
  const steps = facts.slice(-40).map((f) => ({
    seq: f.seq,
    generation: f.generation,
    state: f.state,
    summary: f.summary,
    ...(f.outcome ? { outcome: f.outcome } : {}),
    ...(f.disposition ? { disposition: f.disposition } : {}),
    ...(f.decisionId ? { decisionId: f.decisionId } : {}),
    acceptedAt: f.acceptedAt,
  }));
  return { latestStepSummary: latest ? (latest.summary || null) : null, latest, steps, openDecisions };
}

/** @param {string | null} cwd */
function isolatedWorktreeFromCwd(cwd) {
  return cwd && inferRepoRootFromSubagentWorktreePath(cwd) ? cwd : '';
}

/** @param {string | null} callerWt @param {string | null} callerRepo @param {string | null} trackedWt @param {string | null} trackedRepo @param {any} ex @param {any} link */
function hasCallerOverrideConflict(callerWt, callerRepo, trackedWt, trackedRepo, ex, link) {
  const explicitNoWorktree = !trackedWt && (ex.isolatedWorktree === false || link.isolation === 'none');
  if (callerWt && explicitNoWorktree) return true;
  if (callerWt && trackedWt && resolveCanonicalPath(callerWt) !== resolveCanonicalPath(trackedWt)) return true;
  if (callerRepo && trackedRepo && resolveCanonicalPath(callerRepo) !== resolveCanonicalPath(trackedRepo)) return true;
  return false;
}

/** @param {Record<string, any>} p @param {any} sources */
function pickWorktreeCoords(p, sources) {
  const { wt, ex, link, linkWt, receiptWt, specWt, chat, live } = sources;
  const trackedWorktreePath = firstTrimmed(
    wt.worktreePath, ex.worktreePath, linkWt.path, linkWt.worktreePath,
    receiptWt.worktreePath, receiptWt.path, specWt.worktreePath, specWt.path,
    chat.worktreePath, isolatedWorktreeFromCwd(live.cwd),
    isolatedWorktreeFromCwd(link.effectiveCwd), isolatedWorktreeFromCwd(chat.cwd),
  ) || null;
  const trackedRepoRoot = firstTrimmed(
    wt.repoRoot, ex.repoRoot, linkWt.repoRoot, receiptWt.repoRoot, specWt.repoRoot,
    trackedWorktreePath ? inferRepoRootFromSubagentWorktreePath(trackedWorktreePath) : '',
  ) || null;

  const callerWt = trimmedStr(p.worktreePath) || null;
  const callerRepo = firstTrimmed(p.repoRoot, p.repoPath) || null;
  const callerOverrideConflict = hasCallerOverrideConflict(callerWt, callerRepo, trackedWorktreePath, trackedRepoRoot, ex, link);
  const worktreePath = trackedWorktreePath || callerWt;
  const repoRoot = trackedRepoRoot || callerRepo || (worktreePath ? inferRepoRootFromSubagentWorktreePath(worktreePath) : null);
  const branchName = firstTrimmed(
    wt.branchName, ex.branchName, linkWt.branch, linkWt.branchName,
    receiptWt.branch, receiptWt.branchName, specWt.branch, specWt.branchName,
    p.branchName, p.branch,
  ) || null;
  const baseRef = firstTrimmed(
    wt.baseSha, ex.baseSha, linkWt.baseCommit, linkWt.baseSha,
    receiptWt.baseSha, receiptWt.baseCommit, specWt.baseCommit,
    p.baseRef, p.baseSha,
  ) || null;
  const isTracked = Boolean(
    trackedWorktreePath && worktreePath && resolveCanonicalPath(worktreePath) === resolveCanonicalPath(trackedWorktreePath),
  );
  return { worktreePath, repoRoot, branchName, baseRef, trackedWorktreePath, isTracked, callerOverrideConflict };
}

/** @param {any} runtime @param {any} bot @param {Record<string, any>} p */
function resolveWorktreeDescriptor(runtime, bot, p) {
  const botId = firstTrimmed(p.botId, bot ? bot.id : '') || null;
  const taskId = firstTrimmed(p.taskId, p.childSessionId, p.dispatchId, p.executionId);
  const { execRec, workRec, worktreeRec } = lookupExecutionForTask(runtime, botId, taskId);
  const linkRec = lookupDelegationLink(runtime, botId, taskId);
  const chatRec = taskId && runtime.botsStore && runtime.botsStore.getChat ? runtime.botsStore.getChat(taskId) : null;
  const ex = execRec || {};
  const wt = worktreeRec || {};
  const link = linkRec || {};
  const linkWt = (link.worktree && typeof link.worktree === 'object') ? link.worktree : {};
  const chat = chatRec || {};
  const live = inspectLiveAgentContext(runtime, firstTrimmed(ex.workerSessionId, link.childId, taskId));
  const receiptWt = (ex.receipt && ex.receipt.worktree) || {};
  const specWt = (ex.spec && ex.spec.worktree) || {};
  const coords = pickWorktreeCoords(p, { wt, ex, link, linkWt, receiptWt, specWt, chat, live });

  return {
    ...coords,
    botId: firstTrimmed(botId, ex.botId, wt.botId, link.botId, workRec ? workRec.botId : '', chat.botId) || null,
    taskId: taskId || null,
    dispatchId: firstTrimmed(ex.dispatchId, wt.dispatchId, link.childId, p.dispatchId) || null,
    execRec,
    workRec,
    worktreeRec,
    linkRec,
    chatRec,
    live,
  };
}

/** @param {string | null} worktreePath @param {string | null} branchName */
async function resolveDetectedBranch(worktreePath, branchName) {
  if (branchName) return branchName;
  if (!worktreePath || !fs.existsSync(worktreePath)) return null;
  try {
    const repo = await detectGitRepository(worktreePath);
    return repo.branch && repo.branch !== 'HEAD' ? repo.branch : null;
  } catch {
    return null;
  }
}

/** @param {any} gitManager @param {any} desc @param {Record<string, any>} opts */
async function safeInspectWorktree(gitManager, desc, opts) {
  if (!desc.worktreePath || opts.inspectWorktree === false) return null;
  try {
    return await gitManager.inspect({
      repoPath: desc.repoRoot || undefined,
      worktreePath: desc.worktreePath,
      baseRef: desc.baseRef || undefined,
      targetRef: firstTrimmed(opts.targetRef, 'HEAD'),
    });
  } catch {
    return null;
  }
}

/** @param {any} snap @param {any} desc @param {boolean} exists */
function deriveWorktreeSnapshotFlags(snap, desc, exists) {
  const receiptWt = (desc.execRec && desc.execRec.receipt && desc.execRec.receipt.worktree) || {};
  const linkWt = (desc.linkRec && desc.linkRec.worktree) || {};
  const wtRec = desc.worktreeRec || {};
  const retained = Boolean(wtRec.retained || receiptWt.retained || linkWt.status === 'retained');
  const hasChanges = snap ? Boolean(snap.hasChanges) : Boolean(receiptWt.hasChanges || retained);
  const reviewReady = Boolean(exists && (hasChanges || retained));
  const fallbackStatus = exists ? (reviewReady ? 'retained' : 'active') : null;
  return {
    hasChanges,
    reviewReady,
    status: wtRec.status || linkWt.status || fallbackStatus,
    changedFilesCount: snap && Array.isArray(snap.files) ? snap.files.length : 0,
  };
}

/** @param {any} gitManager @param {any} desc @param {string | null} metaRoot @param {Record<string, any>} opts */
async function probeWorktreeSnapshot(gitManager, desc, metaRoot, opts) {
  const safePath = Boolean(
    desc.worktreePath
    && !desc.callerOverrideConflict
    && isAllowedIsolatedWorktreePath(desc.worktreePath, desc.repoRoot, metaRoot, desc.trackedWorktreePath),
  );
  const exists = Boolean(safePath && fs.existsSync(desc.worktreePath));
  const snap = exists ? await safeInspectWorktree(gitManager, desc, opts) : null;
  const branch = safePath ? await resolveDetectedBranch(desc.worktreePath, desc.branchName) : desc.branchName;
  const flags = deriveWorktreeSnapshotFlags(snap, desc, exists);
  const s = snap || {};
  return {
    worktreePath: safePath ? desc.worktreePath : null,
    branch,
    branchName: branch,
    repoRoot: s.repoRoot || desc.repoRoot,
    baseRef: desc.baseRef,
    exists,
    ...flags,
    expectedTargetOid: s.targetOid || null,
    expectedSourceTreeOid: s.treeOid || null,
  };
}

/** @param {any} inspected @param {Record<string, any>} params @param {string} targetRef */
function assertMergePreconditions(inspected, params, targetRef) {
  const expectedTargetOid = trimmedStr(params.expectedTargetOid);
  if (expectedTargetOid && inspected.targetOid !== expectedTargetOid) {
    throw makeTaggedError(
      `Target ref "${targetRef}" drifted from ${expectedTargetOid} to ${inspected.targetOid}`,
      'target_ref_drifted',
      { expectedTargetOid, actualTargetOid: inspected.targetOid },
    );
  }
  const expectedSourceTreeOid = trimmedStr(params.expectedSourceTreeOid);
  if (expectedSourceTreeOid && inspected.treeOid !== expectedSourceTreeOid) {
    throw makeTaggedError(
      `Source tree OID ${inspected.treeOid} does not match expected ${expectedSourceTreeOid}`,
      'source_tree_mismatch',
      { expectedSourceTreeOid, actualSourceTreeOid: inspected.treeOid },
    );
  }
  if (!inspected.mergePreview || inspected.mergePreview.clean !== true) {
    throw makeTaggedError(
      'Merge preview is not clean; resolve conflicts before merging worktree.',
      'merge_conflict',
      { mergePreview: inspected.mergePreview },
    );
  }
  return {
    expectedTargetOid: expectedTargetOid || inspected.targetOid || undefined,
    expectedSourceTreeOid: expectedSourceTreeOid || inspected.treeOid || undefined,
  };
}

/** @param {any} desc @param {string | null} metaRoot @param {string} opName */
function assertWorktreeBoundary(desc, metaRoot, opName) {
  if (desc.callerOverrideConflict) {
    throw makeTaggedError(
      `Refusing ${opName}: caller worktree/repo parameters disagree with tracked record for task "${desc.taskId || desc.dispatchId || 'unknown'}".`,
      'invalid_worktree_boundary',
    );
  }
  if (!desc.worktreePath) {
    throw makeTaggedError(
      `worktreePath (or tracked taskId/dispatchId) is required for worktree ${opName}`,
      'invalid_worktree_boundary',
    );
  }
  if (!isAllowedIsolatedWorktreePath(desc.worktreePath, desc.repoRoot, metaRoot, desc.trackedWorktreePath)) {
    throw makeTaggedError(
      `Refusing to ${opName} path outside isolated worktree pool: ${desc.worktreePath}`,
      'invalid_worktree_boundary',
    );
  }
}

/** @param {any} desc @param {any} inspected @param {string} opName */
function assertInspectedRepoBoundary(desc, inspected, opName) {
  const actualRepo = trimmedStr(inspected?.repoRoot);
  const expectedRepo = desc.repoRoot || (desc.worktreePath ? inferRepoRootFromSubagentWorktreePath(desc.worktreePath) : null);
  if (expectedRepo && actualRepo && resolveCanonicalPath(expectedRepo) !== resolveCanonicalPath(actualRepo)) {
    throw makeTaggedError(
      `Refusing ${opName}: inspected repository "${actualRepo}" does not match expected repo "${expectedRepo}".`,
      'invalid_worktree_boundary',
    );
  }
  if (actualRepo && desc.worktreePath && resolveCanonicalPath(actualRepo) === resolveCanonicalPath(desc.worktreePath)) {
    throw makeTaggedError(
      `Refusing ${opName}: worktreePath resolves to primary repository root "${actualRepo}".`,
      'invalid_worktree_boundary',
    );
  }
}

/** @param {any} gitManager @param {any} desc @param {string} expectedTree @param {string} targetRef */
async function verifyDiscardSourceTree(gitManager, desc, expectedTree, targetRef) {
  if (!expectedTree || !fs.existsSync(desc.worktreePath)) return desc.repoRoot;
  const inspected = await gitManager.inspect({
    repoPath: desc.repoRoot || undefined,
    worktreePath: desc.worktreePath,
    baseRef: desc.baseRef || undefined,
    targetRef,
  });
  assertInspectedRepoBoundary(desc, inspected, 'discard');
  if (inspected.treeOid !== expectedTree) {
    throw makeTaggedError(
      `Worktree changed since inspection (${inspected.treeOid} !== ${expectedTree}).`,
      'source_tree_mismatch',
      { expectedSourceTreeOid: expectedTree, actualSourceTreeOid: inspected.treeOid },
    );
  }
  return inspected.repoRoot || desc.repoRoot;
}

/** @param {any} runtime @param {string | null} botId */
function emitWorkerDeckChanged(runtime, botId) {
  if (botId && runtime.eventBus && typeof runtime.eventBus.emit === 'function') {
    runtime.eventBus.emit({ botIds: [botId], kinds: ['workers', 'status'] });
  }
}

/** @param {any} desc @param {any} brief */
function deriveTaskKindAndStatus(desc, brief) {
  const ex = desc.execRec;
  const kind = ex ? (ex.machineKind === 'local' ? 'execution' : 'remote-execution') : 'subagent';
  if (ex && ex.state) return { kind, status: ex.state };
  if (desc.live.running) return { kind, status: 'running' };
  const briefState = brief.latest ? brief.latest.state : '';
  return { kind, status: briefState || 'settled' };
}

/** @param {unknown} v */
function finiteEpochMs(v) {
  return typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null;
}

/** @param {any[]} values */
function firstFiniteEpochMs(...values) {
  for (const v of values) {
    const n = finiteEpochMs(v);
    if (n !== null) return n;
  }
  return null;
}

/** @param {any} ex @param {any} work @param {any} link @param {any} chat */
function resolveTaskDetailCopy(ex, work, link, chat) {
  const spec = ex.spec || {};
  const prompt = firstTrimmed(spec.prompt, link.prompt, link.description, chat.prompt) || null;
  const chatTitle = chat.title && chat.title !== 'Home Chat' ? chat.title : '';
  const title = firstTrimmed(
    spec.title, link.description, spec.description, spec.summary, work.title, chatTitle, excerptPromptTitle(prompt),
  ) || null;
  const description = firstTrimmed(link.description, spec.title, spec.summary) || null;
  return { title, description, prompt };
}

/** @param {string} taskId @param {any} desc */
function resolveTaskDetailMeta(taskId, desc) {
  const ex = desc.execRec || {};
  const work = desc.workRec || {};
  const link = desc.linkRec || {};
  const chat = desc.chatRec || {};
  const spec = ex.spec || {};
  const receipt = ex.receipt || {};
  const inlineCallId = firstTrimmed(spec.inlineCallId, receipt.inlineCallId, link.callId, chat.inlineCallId) || null;
  const sessionId = ex.workerSessionId || link.childId || taskId;
  const childSessionId = ex.workerSessionId || link.childId || (desc.execRec ? null : taskId);
  const copy = resolveTaskDetailCopy(ex, work, link, chat);
  const startedAt = firstFiniteEpochMs(work.startedAt, ex.createdAt, work.createdAt, chat.createdAt);
  const settledAt = firstFiniteEpochMs(ex.settledAt, work.closedAt);
  const updatedAt = firstFiniteEpochMs(ex.updatedAt, work.updatedAt, settledAt, startedAt);
  return {
    executionId: ex.executionId || null,
    childSessionId,
    ...copy,
    startedAt,
    updatedAt,
    settledAt,
    inlineCallId,
    sessionId,
  };
}

/** @param {string} botId @param {string} taskId @param {any} desc @param {any} extras */
function buildTaskDetailPayload(botId, taskId, desc, { parentSessionId, brief, worktree }) {
  const meta = resolveTaskDetailMeta(taskId, desc);
  const { kind, status } = deriveTaskKindAndStatus(desc, brief);
  return {
    botId,
    taskId,
    kind,
    dispatchId: desc.dispatchId,
    executionId: meta.executionId,
    childSessionId: meta.childSessionId,
    parentSessionId,
    status,
    title: meta.title,
    description: meta.description,
    prompt: meta.prompt,
    startedAt: meta.startedAt,
    updatedAt: meta.updatedAt,
    settledAt: meta.settledAt,
    worktree,
    brief,
    execution: desc.execRec || null,
    work: desc.workRec || null,
    receipt: desc.execRec ? desc.execRec.receipt : null,
    spec: desc.execRec ? desc.execRec.spec : null,
    inlineAnchor: { callId: meta.inlineCallId, parentSessionId, sessionId: meta.sessionId },
  };
}

/**
 * Build task-detail aggregator and subagent worktree CAS outcome operations.
 * @param {any} runtime
 * @param {{ gitManager: any, metaRoot: string | null, requireBot: (id: string) => any }} deps
 */
export function createTaskDetailAndWorktreeBridge(runtime, { gitManager, metaRoot, requireBot }) {
  /** @param {any} desc @param {string | null} effectiveRepoRoot @param {string | null} branch */
  async function reclaimSubagentWorktree(desc, effectiveRepoRoot, branch) {
    if (desc.dispatchId && desc.worktreeRec && typeof runtime.worktreeRunner?.cleanupWorktree === 'function') {
      return runtime.worktreeRunner.cleanupWorktree(desc.dispatchId);
    }
    const managedRoots = managedWorktreeRoots(metaRoot, desc.trackedWorktreePath);
    const cleanup = await gitManager.reclaim({
      repoPath: effectiveRepoRoot || desc.repoRoot || undefined,
      worktreePath: desc.worktreePath || undefined,
      branchName: branch || undefined,
      managedRoots,
      force: true,
    });
    if (cleanup && cleanup.ok && desc.dispatchId && runtime.workStore && runtime.workStore.markWorktreeCleaned) {
      runtime.workStore.markWorktreeCleaned(desc.dispatchId);
    }
    return cleanup;
  }

  /** @param {Record<string, any>} params @param {string} opName */
  function resolveCheckedDescriptor(params, opName) {
    const p = params && typeof params === 'object' ? params : {};
    const bot = p.botId ? requireBot(p.botId) : null;
    const desc = resolveWorktreeDescriptor(runtime, bot, p);
    if (opName !== 'diff' && runtime.db && desc.botId) {
      assertBotLeaseActive(runtime.db, desc.botId, p.leaseEpoch);
    }
    return { p, desc };
  }

  /** @param {string} botId @param {string} taskId @param {Record<string, any>} [opts] */
  async function getTaskDetail(botId, taskId, opts = {}) {
    const bot = requireBot(botId);
    const cleanTaskId = trimmedStr(taskId);
    if (!cleanTaskId) throw makeTaggedError('taskId is required');
    const desc = resolveWorktreeDescriptor(runtime, bot, { ...opts, botId: bot.id, taskId: cleanTaskId });
    const ex = desc.execRec || {};
    const link = desc.linkRec || {};
    const chat = desc.chatRec || {};
    const parentSessionId = firstTrimmed(
      opts.parentSessionId, ex.parentSessionId, link.parentSessionId,
      chat.parentSessionId, desc.live.parentSessionId, bot.chatSessionId,
    ) || null;
    const runIds = new Set([cleanTaskId, ex.executionId, ex.dispatchId, ex.workerSessionId, link.childId].filter(Boolean).map(String));
    const brief = collectBriefSummary(runtime, [parentSessionId || '', bot.chatSessionId || '', cleanTaskId], runIds);
    const worktree = await probeWorktreeSnapshot(gitManager, desc, metaRoot, opts);
    return buildTaskDetailPayload(bot.id, cleanTaskId, desc, { parentSessionId, brief, worktree });
  }

  /** @param {Record<string, any>} params */
  async function inspectSubagentWorktreeDiff(params = {}) {
    const { p, desc } = resolveCheckedDescriptor(params, 'diff');
    assertWorktreeBoundary(desc, metaRoot, 'diff');
    const inspected = await gitManager.inspect({
      repoPath: desc.repoRoot || undefined,
      worktreePath: desc.worktreePath || undefined,
      baseRef: desc.baseRef || undefined,
      targetRef: firstTrimmed(p.targetRef, 'HEAD'),
      peerRefs: Array.isArray(p.peerRefs) ? p.peerRefs : undefined,
    });
    assertInspectedRepoBoundary(desc, inspected, 'diff');
    const branch = await resolveDetectedBranch(desc.worktreePath, desc.branchName);
    return {
      ...inspected,
      ok: true,
      botId: desc.botId,
      taskId: desc.taskId,
      dispatchId: desc.dispatchId,
      branch,
      branchName: branch,
      expectedTargetOid: inspected.targetOid || null,
      expectedSourceTreeOid: inspected.treeOid || null,
      reviewReady: Boolean(inspected.hasChanges),
    };
  }

  /** @param {Record<string, any>} params */
  async function mergeSubagentWorktree(params = {}) {
    const { p, desc } = resolveCheckedDescriptor(params, 'merge');
    assertWorktreeBoundary(desc, metaRoot, 'merge');
    const targetRef = firstTrimmed(p.targetRef, 'HEAD');
    const inspected = await gitManager.inspect({
      repoPath: desc.repoRoot || undefined,
      worktreePath: desc.worktreePath || undefined,
      baseRef: desc.baseRef || undefined,
      targetRef,
    });
    assertInspectedRepoBoundary(desc, inspected, 'merge');
    const cas = assertMergePreconditions(inspected, p, targetRef);
    const branch = await resolveDetectedBranch(desc.worktreePath, desc.branchName);
    const sourceRef = firstTrimmed(p.sourceRef, inspected.candidateOid, branch);
    if (!sourceRef) throw makeTaggedError('Could not resolve sourceRef for subagent worktree merge');
    const merge = await gitManager.merge({
      repoPath: inspected.repoRoot,
      sourceRef,
      targetRef,
      expectedTargetOid: cas.expectedTargetOid,
      expectedSourceTreeOid: cas.expectedSourceTreeOid,
      strategy: p.strategy || 'merge',
    });
    if (!merge.ok) throw makeTaggedError(merge.reason || 'Git merge failed', merge.code || 'publish_conflict', merge);
    const cleanup = p.cleanup === false ? null : await reclaimSubagentWorktree(desc, inspected.repoRoot, branch);
    emitWorkerDeckChanged(runtime, desc.botId);
    return {
      ok: true,
      merged: true,
      botId: desc.botId,
      taskId: desc.taskId,
      dispatchId: desc.dispatchId,
      branch,
      branchName: branch,
      merge,
      mergePreview: inspected.mergePreview,
      cleanup,
    };
  }

  /** @param {Record<string, any>} params */
  async function discardSubagentWorktree(params = {}) {
    const { p, desc } = resolveCheckedDescriptor(params, 'discard');
    assertWorktreeBoundary(desc, metaRoot, 'discard');
    const branch = await resolveDetectedBranch(desc.worktreePath, desc.branchName);
    const effectiveRepoRoot = await verifyDiscardSourceTree(
      gitManager, desc, trimmedStr(p.expectedSourceTreeOid), firstTrimmed(p.targetRef, 'HEAD'),
    );
    const cleanup = await reclaimSubagentWorktree(desc, effectiveRepoRoot, branch);
    if (desc.dispatchId && runtime.workStore && runtime.workStore.closeWorkByDispatch) {
      runtime.workStore.closeWorkByDispatch(desc.dispatchId, { reason: 'owner_reset' });
    }
    emitWorkerDeckChanged(runtime, desc.botId);
    return {
      ok: true,
      discarded: true,
      botId: desc.botId,
      taskId: desc.taskId,
      dispatchId: desc.dispatchId,
      worktreePath: desc.worktreePath,
      branch,
      branchName: branch,
      cleanup,
    };
  }

  return {
    getTaskDetail,
    inspectSubagentWorktreeDiff,
    mergeSubagentWorktree,
    discardSubagentWorktree,
  };
}
