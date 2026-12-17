/**
 * Group Coordinator Plan-Gate (`awaiting_approval` -> bounded DAG <= 3, `depth <= 6`,
 * cycle guards, Phase 2 summary) and group image/reply-mode normalization helpers.
 */
import crypto from 'node:crypto';
import {
  BOT_GROUP_LIMITS,
  BOT_WORKER_MAX_CONCURRENCY,
  buildQuotedRoomHistory,
  resolveGroupTargets,
} from '../../src/shared/index.js';
import { isStoppedAt } from './groups-store.js';
import { memberSessionKey } from './groups-handoff.js';
import { createPlanExecutionRunner } from './groups-plan-runner.js';
import { normalizePlanStepExecutionFields, stepUsesExecutionEngine } from './groups-plan-spec.js';

export const MAX_PLAN_DEPTH = 6;
export const MAX_PLAN_CONCURRENCY = BOT_WORKER_MAX_CONCURRENCY;
export const COORDINATOR_META_KEY = '__replyModeCoordinatorBotId__';

/** @param {string} groupId @param {string} messageId */
export function buildPlanPhase1OperationId(groupId, messageId) {
  return `gop-plan-p1:${String(groupId)}:${String(messageId)}`;
}

/** @param {number} planRevision @param {string} stepId */
export function buildPlanStepKey(planRevision, stepId) {
  return `r${planRevision}:${String(stepId)}`;
}

/** @param {string} groupId @param {string} messageId @param {number} planRevision @param {string} stepId */
export function buildPlanStepOperationId(groupId, messageId, planRevision, stepId) {
  return `gop-plan-step:${String(groupId)}:${String(messageId)}:r${planRevision}:${String(stepId)}`;
}

/** @param {string} groupId @param {string} messageId @param {number} planRevision */
export function buildPlanSummaryOperationId(groupId, messageId, planRevision) {
  return `gop-plan-summary:${String(groupId)}:${String(messageId)}:r${planRevision}`;
}

/** @param {unknown} value */
export const cleanStr = (value) => (typeof value === 'string' && value.trim() ? value.trim() : '');

/** @param {any} raw @param {string[]} keys */
export function firstText(raw, keys) {
  for (const key of keys) {
    const val = cleanStr(raw?.[key]);
    if (val) return val;
  }
  return '';
}

/** @param {any} raw */
function normalizeSingleImage(raw) {
  if (typeof raw === 'string' && raw.trim()) {
    const p = raw.trim();
    return { path: p, name: p.split(/[\\/]/u).pop() || 'image' };
  }
  if (!raw || typeof raw !== 'object') return null;
  const p = cleanStr(raw.path ?? raw.url);
  const dataUrl = cleanStr(raw.dataUrl);
  if (!p && !dataUrl) return null;
  const name = cleanStr(raw.name ?? raw.alt) || (p ? p.split(/[\\/]/u).pop() : 'image') || 'image';
  const mimeType = cleanStr(raw.mimeType);
  return { name, ...(p ? { path: p } : {}), ...(dataUrl ? { dataUrl } : {}), ...(mimeType ? { mimeType } : {}) };
}

/** @param {any} rawImages */
export function normalizeGroupImages(rawImages) {
  if (!Array.isArray(rawImages)) return [];
  return rawImages.slice(0, BOT_GROUP_LIMITS.maxImages).map(normalizeSingleImage).filter(Boolean);
}

/** @param {Array<any>} images */
export function formatImageLines(images) {
  if (!Array.isArray(images) || images.length === 0) return '';
  return `[Attachments: ${images.map((img) => (img.path ? `${img.name} (${img.path})` : img.name)).join(', ')}]`;
}

/** @param {any} rawReplyMode @param {string[]} botIds */
export function parseCoordinatorReplyMode(rawReplyMode, botIds) {
  if (rawReplyMode === 'coordinator') {
    const coordinatorBotId = botIds[0] ?? '';
    if (!coordinatorBotId) throw Object.assign(new Error('Coordinator mode requires at least one bot'), { code: 'invalid_argument' });
    return { kind: 'coordinator', coordinatorBotId };
  }
  if (!rawReplyMode || typeof rawReplyMode !== 'object' || rawReplyMode.kind !== 'coordinator') return null;
  const coordinatorBotId = cleanStr(rawReplyMode.coordinatorBotId ?? rawReplyMode.botId) || (botIds[0] ?? '');
  if (!coordinatorBotId || !botIds.includes(coordinatorBotId)) {
    throw Object.assign(new Error('coordinatorBotId must be a member of the group'), { code: 'invalid_argument' });
  }
  return { kind: 'coordinator', coordinatorBotId };
}

/** @param {any} group */
export function resolveStoredCoordinatorId(group) {
  if (!group) return null;
  const ids = group.botIds ?? [];
  if (group.replyMode?.kind === 'coordinator') {
    const id = cleanStr(group.replyMode.coordinatorBotId ?? group.replyMode.botId);
    return id && ids.includes(id) ? id : null;
  }
  const marker = cleanStr(group.memberSessionIds?.[COORDINATOR_META_KEY]);
  return marker && ids.includes(marker) ? marker : null;
}

/** @param {Map<string, Set<string>>} adj */
function hasGraphCycle(adj) {
  /** @type {Map<string, number>} */
  const color = new Map();
  /** @type {Set<string>} */
  const nodes = new Set(adj.keys());
  for (const targets of adj.values()) for (const t of targets) nodes.add(t);
  /** @param {string} node @returns {boolean} */
  function visit(node) {
    color.set(node, 1);
    for (const next of adj.get(node) ?? []) {
      const state = color.get(next) ?? 0;
      if (state === 1 || (state === 0 && visit(next))) return true;
    }
    color.set(node, 2);
    return false;
  }
  for (const node of nodes) {
    if ((color.get(node) ?? 0) === 0 && visit(node)) return true;
  }
  return false;
}

/** @param {any} raw @param {number} idx @param {string} coordinatorBotId @param {Set<string>} memberSet @param {number} baseDepth @param {number} maxDepth @param {Set<string>} pausedSet @param {((botId: string) => boolean) | null} isBotStopped @param {Record<string, any>} [specOptions] */
function normalizeAndCheckStep(raw, idx, coordinatorBotId, memberSet, baseDepth, maxDepth, pausedSet, isBotStopped, specOptions = {}) {
  if (!raw || typeof raw !== 'object') {
    throw Object.assign(new Error(`Plan step #${idx + 1} must be an object`), { code: 'invalid_argument' });
  }
  const stepId = firstText(raw, ['stepId', 'id']) || `step-${idx + 1}`;
  const botId = firstText(raw, ['botId', 'toBotId']);
  const explicitFrom = firstText(raw, ['fromBotId']);
  const fromBotId = explicitFrom ? explicitFrom : (botId === coordinatorBotId ? null : coordinatorBotId);
  const task = firstText(raw, ['task', 'prompt', 'text']);
  const depth = Number.isInteger(raw?.depth) ? raw.depth : baseDepth;
  const dependsOn = Array.isArray(raw?.dependsOn) ? [...new Set(raw.dependsOn.map(cleanStr).filter(Boolean))] : [];
  if (!botId || !memberSet.has(botId)) {
    throw Object.assign(new Error(`Plan step ${stepId} targets non-member bot: ${botId || 'missing'}`), { code: 'invalid_argument' });
  }
  if (pausedSet.has(botId)) {
    throw Object.assign(new Error(`Plan step ${stepId} targets paused bot: ${botId}`), {
      code: 'invalid_state', data: { stepId, botId, reason: 'bot_paused' },
    });
  }
  if (typeof isBotStopped === 'function' && isBotStopped(botId)) {
    throw Object.assign(new Error(`Plan step ${stepId} targets stopped bot: ${botId}`), {
      code: 'invalid_state', data: { stepId, botId, reason: 'bot_stopped' },
    });
  }
  if (!task) throw Object.assign(new Error(`Plan step ${stepId} is missing a task`), { code: 'invalid_argument' });
  if (depth < 0 || depth > maxDepth) {
    throw Object.assign(new Error(`Plan step ${stepId} depth ${depth} exceeds max depth ${maxDepth}`), {
      code: 'depth_exceeded', data: { stepId, depth, maxDepth },
    });
  }
  const execFields = normalizePlanStepExecutionFields(raw, stepId, specOptions);
  return { stepId, fromBotId, botId, task, depth, dependsOn, ...execFields };
}

/** @param {Array<any>} normalized @param {Map<string, any>} byId */
function assertNoPlanCycles(normalized, byId) {
  /** @type {Map<string, Set<string>>} */
  const botAdj = new Map();
  /** @type {Map<string, Set<string>>} */
  const depAdj = new Map();
  for (const step of normalized) {
    if (step.fromBotId && step.fromBotId === step.botId) {
      throw Object.assign(new Error(`Delegation self-loop detected: ${step.fromBotId} -> ${step.botId}`), {
        code: 'loop_detected', data: { fromBotId: step.fromBotId, toBotId: step.botId },
      });
    }
    if (step.fromBotId) {
      const edges = botAdj.get(step.fromBotId) ?? new Set();
      edges.add(step.botId);
      botAdj.set(step.fromBotId, edges);
    }
    const deps = new Set();
    for (const depId of step.dependsOn) {
      if (depId === step.stepId) {
        throw Object.assign(new Error(`Step dependency self-loop detected: ${step.stepId}`), {
          code: 'loop_detected', data: { stepId: step.stepId },
        });
      }
      if (!byId.has(depId)) {
        throw Object.assign(new Error(`Plan step ${step.stepId} depends on unknown step: ${depId}`), {
          code: 'invalid_argument', data: { stepId: step.stepId, missingDepId: depId },
        });
      }
      deps.add(depId);
    }
    depAdj.set(step.stepId, deps);
  }
  if (hasGraphCycle(botAdj)) throw Object.assign(new Error('Bot delegation cycle detected in coordinator plan'), { code: 'loop_detected' });
  if (hasGraphCycle(depAdj)) throw Object.assign(new Error('Step dependency cycle detected in coordinator plan'), { code: 'loop_detected' });
}

/**
 * Validate Coordinator Phase 2 steps against `depth <= maxDepth` (default 6),
 * duplicate `stepId`, unknown `dependsOn`, bot delegation cycles, `dependsOn`
 * DAG cycles, and paused/stopped target bots.
 * @param {{
 *   coordinatorBotId: string,
 *   steps: Array<any>,
 *   memberBotIds: string[],
 *   baseDepth?: number,
 *   maxDepth?: number,
 *   pausedBotIds?: Iterable<string> | null,
 *   isBotStopped?: ((botId: string) => boolean) | null,
 *   allowCustomVerifyCmd?: boolean,
 *   customVerifyProfiles?: Record<string, string> | null,
 *   dshHome?: string,
 * }} input
 */
export function validatePlanSteps({
  coordinatorBotId,
  steps,
  memberBotIds,
  baseDepth = 1,
  maxDepth = MAX_PLAN_DEPTH,
  pausedBotIds = null,
  isBotStopped = null,
  allowCustomVerifyCmd = false,
  customVerifyProfiles = null,
  dshHome = '',
}) {
  if (!Array.isArray(steps) || steps.length === 0) {
    throw Object.assign(new Error('Plan must include at least one step'), { code: 'invalid_argument' });
  }
  const memberSet = new Set(memberBotIds ?? []);
  const pausedSet = new Set(pausedBotIds ?? []);
  const specOptions = { allowCustomVerifyCmd, customVerifyProfiles, dshHome };
  /** @type {Map<string, any>} */
  const byId = new Map();
  const normalized = steps.map((raw, idx) => {
    const item = normalizeAndCheckStep(raw, idx, coordinatorBotId, memberSet, baseDepth, maxDepth, pausedSet, isBotStopped, specOptions);
    if (byId.has(item.stepId)) {
      throw Object.assign(new Error(`Duplicate plan stepId: ${item.stepId}`), {
        code: 'invalid_argument', data: { stepId: item.stepId },
      });
    }
    byId.set(item.stepId, item);
    return item;
  });
  assertNoPlanCycles(normalized, byId);

  /** @type {Map<string, number>} */
  const depthMemo = new Map();
  /** @param {string} stepId @returns {number} */
  function chainDepth(stepId) {
    const cached = depthMemo.get(stepId);
    if (cached !== undefined) return cached;
    const step = byId.get(stepId);
    const parentDepths = (step?.dependsOn ?? [])
      .filter((/** @type {string} */ d) => byId.has(d))
      .map((/** @type {string} */ d) => chainDepth(d) + 1);
    const eff = Math.max(step?.depth ?? baseDepth, ...parentDepths);
    depthMemo.set(stepId, eff);
    return eff;
  }
  for (const step of normalized) {
    const eff = chainDepth(step.stepId);
    if (eff > maxDepth) {
      throw Object.assign(new Error(`Plan dependency chain depth ${eff} exceeds max depth ${maxDepth}`), {
        code: 'depth_exceeded', data: { stepId: step.stepId, depth: eff, maxDepth },
      });
    }
    step.depth = eff;
  }
  return normalized;
}

/** @param {string} planText */
function extractJsonPlan(planText) {
  const fenced = /```(?:json)?\s*([\s\S]*?)```/iu.exec(planText);
  const candidate = (fenced ? fenced[1] : planText).trim();
  if (!candidate.startsWith('{') && !candidate.startsWith('[')) return null;
  try { return JSON.parse(candidate); } catch { return null; }
}

const OPTIONAL_PLAN_STEP_STR_KEYS = Object.freeze(['verifyProfileId', 'verifyCmd', 'cwd', 'into', 'doneMeans']);

/** @param {any} entry @param {any} target */
function resolvePlanStepWorkerMeta(entry, target) {
  const nested = entry?.executionSpec && typeof entry.executionSpec === 'object' ? entry.executionSpec : null;
  const src = nested ? { ...entry, ...nested } : (entry ?? {});
  const workerAgent = cleanStr(src.workerAgent) || cleanStr(target?.defaultWorkerAgent) || null;
  const workerRuntime = cleanStr(src.workerRuntime) || (workerAgent ? 'acp' : 'native');
  const workerModel = cleanStr(src.workerModel) || cleanStr(target?.defaultWorkerModel) || null;
  /** @type {Record<string, any>} */
  const meta = {
    workerAgent,
    workerRuntime,
    workerLabel: cleanStr(src.workerLabel) || workerAgent || 'Wisle Core',
  };
  if (workerModel) meta.workerModel = workerModel;
  for (const key of OPTIONAL_PLAN_STEP_STR_KEYS) {
    const val = cleanStr(src[key]);
    if (val) meta[key] = val;
  }
  if (nested) meta.executionSpec = nested;
  return meta;
}

/** @param {any} entry @param {number} index @param {Array<any>} memberBots @param {string} coordinatorBotId */
function mapParsedPlanStep(entry, index, memberBots, coordinatorBotId) {
  const fallbackId = `step-${index + 1}`;
  if (!entry || typeof entry !== 'object') {
    return {
      stepId: fallbackId, fromBotId: null, botId: '', botName: '', task: '',
      depth: 1, dependsOn: [], status: 'pending', reply: null, error: null,
    };
  }
  const rawTarget = cleanStr(entry.botId ?? entry.toBotId ?? entry.bot ?? entry.botName);
  const target = memberBots.find((b) => b.id === rawTarget)
    ?? memberBots.find((b) => b.name.toLowerCase() === rawTarget.toLowerCase());
  const botId = target ? target.id : rawTarget;
  const explicitFrom = cleanStr(entry.fromBotId);
  const fromBotId = explicitFrom ? explicitFrom : (botId === coordinatorBotId ? null : coordinatorBotId);
  const task = cleanStr(entry.task ?? entry.prompt ?? entry.instruction ?? entry.text);
  return {
    stepId: cleanStr(entry.stepId ?? entry.id) || fallbackId,
    fromBotId,
    botId,
    botName: target ? target.name : rawTarget,
    task,
    ...resolvePlanStepWorkerMeta(entry, target),
    depth: Number.isInteger(entry.depth) ? entry.depth : 1,
    dependsOn: Array.isArray(entry.dependsOn) ? [...new Set(entry.dependsOn.map(cleanStr).filter(Boolean))] : [],
    status: 'pending',
    verifyStatus: null,
    verifyExitCode: null,
    reply: null,
    error: null,
  };
}

/** @param {string} planText @param {Array<any>} allMemberBots @param {string} coordinatorBotId */
function parseCoordinatorPlanSteps(planText, allMemberBots, coordinatorBotId) {
  const parsed = extractJsonPlan(planText);
  const rawSteps = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.steps) ? parsed.steps : null);
  if (rawSteps?.length) {
    return rawSteps.map((/** @type {any} */ e, /** @type {number} */ i) => mapParsedPlanStep(e, i, allMemberBots, coordinatorBotId));
  }
  const nonCoords = allMemberBots.filter((b) => b.id !== coordinatorBotId && !b.paused);
  const targets = nonCoords.length > 0 ? nonCoords : allMemberBots.filter((b) => !b.paused);
  return targets.map((bot, idx) => {
    const workerAgent = cleanStr(bot.defaultWorkerAgent) || null;
    return {
      stepId: `step-${idx + 1}`,
      fromBotId: bot.id === coordinatorBotId ? null : coordinatorBotId,
      botId: bot.id,
      botName: bot.name,
      task: planText || 'Execute your part of the coordinator plan.',
      workerAgent,
      workerRuntime: workerAgent ? 'acp' : 'native',
      workerLabel: workerAgent || 'Wisle Core',
      depth: 1,
      dependsOn: [],
      status: 'pending',
      verifyStatus: null,
      verifyExitCode: null,
      reply: null,
      error: null,
    };
  });
}

/** @param {any} deps */
export function createCoordinatorPlanGate({
  ctx = null,
  dshHome = '',
  botsStore,
  groupsStore,
  eventBus,
  enrichGroup,
  ensureMemberSession,
  driveMemberReply,
  executionEngine = null,
  beginAdmission = null,
  isAdmissionOpen = null,
}) {
  /** @type {Map<string, { groupId: string, messageId: string, planRevision: number, threadId: string }>} */
  const activePlanExecutions = new Map();
  const admissionOpen = () => (typeof isAdmissionOpen === 'function' ? Boolean(isAdmissionOpen()) : true);

  /** @param {string} groupId @param {string} messageId @param {number} planRevision */
  const planExecutionKey = (groupId, messageId, planRevision) => `${groupId}:${messageId}:r${planRevision}`;

  /** @param {string} groupId @param {string} messageId @param {string | null} [preferredThreadId] */
  function findGroupMessage(groupId, messageId, preferredThreadId = null) {
    const group = groupsStore.getGroup(groupId);
    if (!group) throw Object.assign(new Error(`Group not found: ${groupId}`), { code: 'not_found' });
    const message = groupsStore.getMessageById(messageId);
    const threadId = message?.threadId ?? '';
    if (message?.groupId !== groupId || (preferredThreadId != null && threadId !== preferredThreadId)) {
      throw Object.assign(new Error(`Group message not found: ${messageId}`), { code: 'not_found' });
    }
    return { group: enrichGroup(group), message, threadId };
  }

  /** @param {string} ownerMessageId @param {string} operationId @param {string} nextStatus @param {Record<string, any>} patch */
  function commitPhase1Terminal(ownerMessageId, operationId, nextStatus, patch) {
    groupsStore.updateMessage(ownerMessageId, (/** @type {any} */ msg) => ({
      ...msg,
      planGate: { ...(msg.planGate ?? {}), status: nextStatus, ...patch, updatedAt: Date.now() },
    }));
    groupsStore.deletePending(operationId);
    eventBus.emit({ kinds: ['groups'] });
  }

  /** @param {any} latestGroup @param {string} coordinatorBotId @param {string} reply */
  function parseAndValidatePhase1Steps(latestGroup, coordinatorBotId, reply) {
    const memberBots = (latestGroup.botIds ?? []).map((/** @type {string} */ id) => botsStore.getBot(id)).filter(Boolean);
    const pausedBotIds = memberBots.filter((/** @type {any} */ b) => b.paused).map((/** @type {any} */ b) => b.id);
    const parsedSteps = parseCoordinatorPlanSteps(reply, memberBots, coordinatorBotId);
    try {
      const validated = validatePlanSteps({
        coordinatorBotId, steps: parsedSteps, memberBotIds: latestGroup.botIds ?? [],
        baseDepth: 1, maxDepth: MAX_PLAN_DEPTH, pausedBotIds,
      });
      const botById = new Map(memberBots.map((/** @type {any} */ b) => [b.id, b]));
      return {
        ok: true,
        steps: validated.map((s) => ({
          ...s, botName: botById.get(s.botId)?.name ?? s.botId, status: 'pending', reply: null, error: null,
        })),
      };
    } catch (err) {
      return {
        ok: false,
        errMsg: err instanceof Error ? err.message : String(err),
        errCode: /** @type {any} */ (err)?.code || 'invalid_argument',
      };
    }
  }

  /** @param {{ groupId: string, ownerMessageId: string, ownerMessageSeq?: number, coordinatorBotId: string, operationId: string, res: any }} input */
  function finalizeCoordinatorPhase1({ groupId, ownerMessageId, ownerMessageSeq = 0, coordinatorBotId, operationId, res }) {
    const latestGroup = groupsStore.getGroup(groupId);
    const seq = Number.isInteger(ownerMessageSeq) ? ownerMessageSeq : 0;
    const isStopped = Boolean(res?.stopped || res?.status === 'stopped')
      || !latestGroup
      || isStoppedAt(latestGroup, '*', seq)
      || isStoppedAt(latestGroup, coordinatorBotId, seq);
    if (isStopped || res?.status === 'error') {
      const nextStatus = isStopped ? 'stopped' : 'failed';
      commitPhase1Terminal(ownerMessageId, operationId, nextStatus, { error: res?.error ?? null });
      return { ...res, planStatus: nextStatus };
    }
    const reply = res?.reply || '';
    const check = parseAndValidatePhase1Steps(latestGroup, coordinatorBotId, reply);
    if (!check.ok) {
      commitPhase1Terminal(ownerMessageId, operationId, 'failed', {
        error: check.errMsg, errorCode: check.errCode, planText: reply, steps: [],
      });
      return { ...res, planStatus: 'failed', error: check.errMsg, errorCode: check.errCode, steps: [] };
    }
    let nextRevision = 1;
    groupsStore.updateMessage(ownerMessageId, (/** @type {any} */ msg) => {
      const prevRev = Number.isInteger(msg.planGate?.planRevision) && msg.planGate.planRevision > 0 ? msg.planGate.planRevision : 0;
      nextRevision = prevRev + 1;
      return {
        ...msg,
        planGate: {
          ...(msg.planGate ?? {}), status: 'awaiting_approval', planRevision: nextRevision,
          coordinatorBotId, planText: reply, steps: check.steps, error: null, errorCode: null, updatedAt: Date.now(),
        },
      };
    });
    groupsStore.deletePending(operationId);
    eventBus.emit({ kinds: ['groups'] });
    return { ...res, planStatus: 'awaiting_approval', planRevision: nextRevision, steps: check.steps };
  }

  /** @param {{ group: any, ownerMessage: any, coordinatorBot: any, sessionId: string, operationId: string, quotedHistory: string }} input */
  async function driveCoordinatorPhase1({ group, ownerMessage, coordinatorBot, sessionId, operationId, quotedHistory }) {
    const memberBots = (group.botIds ?? []).map((/** @type {string} */ id) => botsStore.getBot(id)).filter(Boolean);
    const rosterLines = memberBots.map((/** @type {any} */ b) => `- ${b.name} (botId: ${b.id})${b.paused ? ' [paused]' : ''}`).join('\n');
    const imgLine = formatImageLines(ownerMessage.images);
    const planPrompt = [
      `[Wisle: Group "${group.name}" · Coordinator Plan Phase 1]`,
      quotedHistory, '', 'Available group members:', rosterLines, '',
      `${ownerMessage.authorName || 'Owner'}: ${ownerMessage.text}`, ...(imgLine ? [imgLine] : []), '',
      'Produce an execution plan JSON block: {"summary":"...","steps":[{"stepId":"step-1","botId":"...","task":"...","dependsOn":[]}]}',
    ].join('\n');

    const res = await driveMemberReply({
      groupId: group.id, threadId: ownerMessage.threadId ?? '', ownerMessage, bot: coordinatorBot,
      sessionId, operationId, quotedHistory, customPrompt: planPrompt, enableHandoff: false,
      deletePendingOnComplete: false,
    });
    return finalizeCoordinatorPhase1({
      groupId: group.id,
      ownerMessageId: ownerMessage.id,
      ownerMessageSeq: ownerMessage.sequence,
      coordinatorBotId: coordinatorBot.id,
      operationId,
      res,
    });
  }

  /** @param {{ groupId: string, threadId: string, text: string, images: Array<any>, params: Record<string, any> }} input */
  async function prepareCoordinatorDispatch({ groupId, threadId, text, images, params }) {
    const group = enrichGroup(groupsStore.getGroup(groupId));
    const coordinatorBot = botsStore.getBot(group.replyMode.coordinatorBotId);
    if (!coordinatorBot || coordinatorBot.paused) {
      throw Object.assign(new Error('Coordinator bot is unavailable or paused'), { code: 'invalid_state' });
    }
    const historyBefore = groupsStore.readMessages(groupId, { threadId, limit: 40 }).messages;
    const sessionId = await ensureMemberSession(groupsStore.getGroup(groupId), coordinatorBot, threadId);
    const msgId = params.messageId || crypto.randomUUID();
    const opId = buildPlanPhase1OperationId(groupId, msgId);
    const rootRequestId = params.rootRequestId || msgId;
    const quotedHistory = buildQuotedRoomHistory(historyBefore, null, { botId: coordinatorBot.id, sessionId });
    const appended = groupsStore.appendMessage(groupId, {
      id: msgId, rootRequestId, threadId,
      author: { kind: 'owner' }, authorName: String(params.authorName ?? '你'),
      text, images, targetBotIds: [coordinatorBot.id],
      turns: [{ operationId: opId, botId: coordinatorBot.id, botName: coordinatorBot.name, sessionId, phase: 'plan', status: 'running', reply: null, rootRequestId }],
      planGate: {
        status: 'planning', planRevision: 0, coordinatorBotId: coordinatorBot.id, planText: null, steps: [],
        depth: 1, maxDepth: MAX_PLAN_DEPTH, createdAt: Date.now(), approvedAt: null, completedAt: null, summary: null,
      },
    }, { operationId: opId });

    if (appended.deduplicated) return { kind: 'coordinator', group, appended, deduplicated: true, targetBotIds: [coordinatorBot.id] };
    groupsStore.enqueuePendingOnce?.(opId, groupId, {
      messageId: appended.message.id, rootRequestId, rootSequence: appended.message.sequence,
      botId: coordinatorBot.id, sessionId, threadId, phase: 'plan', quotedHistory,
      triggerText: text, authorName: appended.message.authorName,
    });
    eventBus.emit({ kinds: ['groups'] });
    return { kind: 'coordinator', group, coordinatorBot, sessionId, opId, quotedHistory, appended, deduplicated: false, targetBotIds: [coordinatorBot.id] };
  }

  const { prepareApprovedStepPlans, executeClaimedPlan, resumeExecutingPlan, resumePlanningPhase, recordPlanStepResult } = createPlanExecutionRunner({
    ctx,
    dshHome,
    groupsStore,
    botsStore,
    eventBus,
    executionEngine,
    activePlanExecutions,
    admissionOpen,
    findGroupMessage,
    ensureMemberSession,
    driveMemberReply,
    driveCoordinatorPhase1,
    finalizeCoordinatorPhase1,
    formatImageLines,
    cleanStr,
    buildPlanStepKey,
    buildPlanStepOperationId,
    buildPlanSummaryOperationId,
    planExecutionKey,
    MAX_PLAN_CONCURRENCY,
    MAX_PLAN_DEPTH,
  });

  /** @param {string | Record<string, any>} groupIdOrParams @param {string} [maybeMessageId] @param {Record<string, any>} [maybeOptions] */
  function parseApprovePlanParams(groupIdOrParams, maybeMessageId, maybeOptions) {
    const params = typeof groupIdOrParams === 'object' && groupIdOrParams !== null
      ? groupIdOrParams
      : { groupId: groupIdOrParams, messageId: maybeMessageId, ...(maybeOptions ?? {}) };
    const groupId = firstText(params, ['groupId', 'id']);
    const messageId = cleanStr(params.messageId);
    if (!groupId || !messageId) throw Object.assign(new Error('groupId and messageId are required'), { code: 'invalid_argument' });
    const rawRev = params.planRevision ?? params.expectedPlanRevision;
    const expectedPlanRevision = rawRev !== undefined && rawRev !== null && rawRev !== '' ? Number(rawRev) : undefined;
    if (expectedPlanRevision !== undefined && (!Number.isInteger(expectedPlanRevision) || expectedPlanRevision <= 0)) {
      throw Object.assign(new Error('planRevision must be a positive integer'), { code: 'invalid_argument' });
    }
    const maxConcurrency = Math.max(1, Math.min(Number(params.maxConcurrency) || MAX_PLAN_CONCURRENCY, MAX_PLAN_CONCURRENCY));
    return { params, groupId, messageId, expectedPlanRevision, maxConcurrency };
  }

  /** @param {{ rawGroup: any, message: any, gate: any, planRevision: number, threadId: string, groupId: string, messageId: string, validatedSteps: any[] }} ctx */
  function buildApprovedEntries({ rawGroup, message, gate, planRevision, threadId, groupId, messageId, validatedSteps }) {
    const activeSteps = [];
    const existingTurns = Array.isArray(message.turns) ? [...message.turns] : [];
    const existingTurnOps = new Set(existingTurns.map((/** @type {any} */ t) => t.operationId));
    const pendingEntries = [];
    for (const step of validatedSteps) {
      const bot = botsStore.getBot(step.botId);
      if (!bot) throw Object.assign(new Error(`Bot not found: ${step.botId}`), { code: 'not_found' });
      const operationId = buildPlanStepOperationId(groupId, messageId, planRevision, step.stepId);
      const stepKey = buildPlanStepKey(planRevision, step.stepId);
      const preSid = cleanStr(rawGroup.memberSessionIds?.[memberSessionKey(bot.id, threadId)]) || null;
      const workerMeta = resolvePlanStepWorkerMeta(step, bot);
      const dispatchId = stepUsesExecutionEngine({ ...step, ...workerMeta }) ? `plan-${crypto.randomUUID()}` : undefined;
      const entry = {
        dispatchId, stepId: step.stepId, stepKey, planRevision, attemptEpoch: 1, fromBotId: step.fromBotId,
        botId: bot.id, botName: bot.name, task: step.task, depth: step.depth, dependsOn: step.dependsOn,
        ...workerMeta,
        ...(step.executionSpec ? { executionSpec: step.executionSpec } : {}),
        operationId, sessionId: preSid, status: 'pending', verifyStatus: null, verifyExitCode: null, reply: null, error: null,
      };
      activeSteps.push(entry);
      if (!existingTurnOps.has(operationId)) {
        existingTurnOps.add(operationId);
        existingTurns.push({
          operationId, dispatchId, botId: bot.id, botName: bot.name, sessionId: preSid,
          phase: 'execute', planRevision, stepId: step.stepId, stepKey, depth: step.depth, status: 'running', reply: null,
        });
      }
      pendingEntries.push({
        operationId, dispatchId,
        context: {
          messageId, rootRequestId: message.rootRequestId || messageId, rootSequence: message.sequence,
          botId: bot.id, sessionId: preSid, threadId, phase: 'execute', planRevision,
          stepId: step.stepId, stepKey, depth: step.depth, dependsOn: step.dependsOn, task: step.task, planText: gate.planText ?? '',
        },
      });
    }
    return { activeSteps, existingTurns, pendingEntries };
  }

  /** @param {string | Record<string, any>} groupIdOrParams @param {string} [maybeMessageId] @param {Record<string, any>} [maybeOptions] */
  async function approveGroupPlan(groupIdOrParams, maybeMessageId = undefined, maybeOptions = {}) {
    const { params, groupId, messageId, expectedPlanRevision, maxConcurrency } = parseApprovePlanParams(
      groupIdOrParams, maybeMessageId, maybeOptions,
    );

    const admissionPermit = typeof beginAdmission === 'function'
      ? beginAdmission(`dsh-bots:group-plan-approve:${groupId}:${messageId}`)
      : null;
    let permitReleased = false;
    const releasePermit = () => {
      if (permitReleased) return;
      permitReleased = true;
      admissionPermit?.release?.();
    };

    let claimed;
    try {
      // Synchronous SQLite CAS BEFORE any await: atomically flips awaiting_approval -> executing
      // keyed by (groupId, messageId, planRevision) and enqueues stable (planRevision, stepId) ops.
      claimed = groupsStore.claimPlanGateApproval({
        groupId,
        messageId,
        expectedPlanRevision,
        /** @param {{ group: any, message: any, gate: any, planRevision: number }} claimCtx */
        buildPlanUpdate({ group: rawGroup, message, gate, planRevision }) {
          const enriched = enrichGroup(rawGroup);
          const threadId = String(message.threadId ?? '');
          const coordinatorBotId = cleanStr(gate.coordinatorBotId || enriched.replyMode?.coordinatorBotId);
          const coordinatorBot = botsStore.getBot(coordinatorBotId);
          if (!coordinatorBot) throw Object.assign(new Error(`Coordinator bot not found: ${coordinatorBotId}`), { code: 'not_found' });
          if (coordinatorBot.paused || !(enriched.botIds ?? []).includes(coordinatorBot.id)) {
            const reason = coordinatorBot.paused ? 'coordinator_paused' : 'coordinator_removed';
            throw Object.assign(new Error(`Coordinator bot is unavailable: ${reason}`), {
              code: 'invalid_state', data: { botId: coordinatorBotId, reason },
            });
          }
          const pausedBotIds = (enriched.botIds ?? []).filter((/** @type {string} */ id) => botsStore.getBot(id)?.paused);
          const validatedSteps = validatePlanSteps({
            coordinatorBotId,
            steps: Array.isArray(params.steps) ? params.steps : gate.steps,
            memberBotIds: enriched.botIds,
            baseDepth: Number.isInteger(gate.depth) ? gate.depth : 1,
            maxDepth: MAX_PLAN_DEPTH,
            pausedBotIds,
            isBotStopped: (bid) => isStoppedAt(rawGroup, bid, message.sequence),
          });
          const { activeSteps, existingTurns, pendingEntries } = buildApprovedEntries({
            rawGroup, message, gate, planRevision, threadId, groupId, messageId, validatedSteps,
          });
          return {
            message: {
              ...message,
              turns: existingTurns,
              planGate: {
                ...gate, status: 'executing', planRevision, approvedAt: Date.now(), maxConcurrency,
                steps: activeSteps.map(({ sessionId: _sid, ...persisted }) => persisted),
              },
            },
            pendingEntries,
            extra: { threadId, coordinatorBot, activeSteps },
          };
        },
      });
    } catch (error) {
      releasePermit();
      throw error;
    }

    if (!claimed.claimed && claimed.alreadyExecuting) {
      releasePermit();
      return {
        alreadyExecuting: true,
        status: 'executing',
        planRevision: claimed.planRevision,
        message: claimed.message,
        planGate: claimed.message.planGate,
        summary: claimed.message.planGate?.summary ?? '',
        results: [],
      };
    }

    const { threadId, coordinatorBot, activeSteps } = claimed.extra;
    const planRevision = claimed.planRevision;
    const execKey = planExecutionKey(groupId, messageId, planRevision);
    activePlanExecutions.set(execKey, { groupId, messageId, planRevision, threadId });
    eventBus.emit({ kinds: ['groups'] });

    try {
      const stepPlans = await prepareApprovedStepPlans(groupId, threadId, messageId, activeSteps);
      // Release short creation permit once steps & sessions are persisted so maintenance locks can
      // inspect active bot-group-plan work without stalling drain on long LLM turns.
      releasePermit();
      return await executeClaimedPlan({
        groupId,
        messageId,
        threadId,
        planRevision,
        maxConcurrency,
        coordinatorBot,
        stepPlans,
      });
    } catch (error) {
      releasePermit();
      groupsStore.updateMessage(messageId, (/** @type {any} */ msg) => ({
        ...msg,
        planGate: msg.planGate
          ? { ...msg.planGate, status: 'failed', error: String(/** @type {any} */ (error)?.message ?? error), updatedAt: Date.now() }
          : msg.planGate,
      }));
      for (const s of activeSteps) groupsStore.deletePending(s.operationId);
      groupsStore.deletePending(buildPlanSummaryOperationId(groupId, messageId, planRevision));
      eventBus.emit({ kinds: ['groups'] });
      throw error;
    } finally {
      releasePermit();
      activePlanExecutions.delete(execKey);
    }
  }

  function listActivePlanExecutions() {
    return [...activePlanExecutions.values()];
  }

  /** @param {{ group: any, groupId: string, threadId: string, text: string, images: Array<any>, params: Record<string, any>, toSharedGroupShape: any }} input */
  async function prepareDirectDispatch({ group, groupId, threadId, text, images, params, toSharedGroupShape }) {
    const sharedShape = toSharedGroupShape(group, threadId);
    const targetBotIds = resolveGroupTargets(text, sharedShape, botsStore.listBots());
    const activeTargets = targetBotIds
      .map((/** @type {string} */ id) => botsStore.getBot(id))
      .filter((/** @type {any} */ bot) => bot && !bot.paused);

    const historyBefore = groupsStore.readMessages(groupId, { threadId, limit: 40 }).messages;
    const msgId = params.messageId || crypto.randomUUID();
    const rootRequestId = params.rootRequestId || msgId;
    const turnsMeta = [];
    const dispatchPlans = [];
    for (const bot of activeTargets) {
      const sessionId = await ensureMemberSession(groupsStore.getGroup(groupId), bot, threadId);
      const opId = `gop-${crypto.randomUUID()}`;
      const quotedHistory = buildQuotedRoomHistory(historyBefore, null, { botId: bot.id, sessionId });
      turnsMeta.push({ operationId: opId, botId: bot.id, botName: bot.name, sessionId, status: 'running', reply: null, rootRequestId });
      dispatchPlans.push({ bot, sessionId, operationId: opId, quotedHistory });
    }
    const appended = groupsStore.appendMessage(groupId, {
      id: msgId, rootRequestId, threadId,
      author: { kind: 'owner' }, authorName: String(params.authorName ?? '你'),
      text, images, targetBotIds: activeTargets.map((/** @type {any} */ b) => b.id), turns: turnsMeta,
    }, { operationId: dispatchPlans[0]?.operationId ?? null });

    if (appended.deduplicated) {
      return { kind: 'direct', appended, dispatchPlans: [], targetBotIds: activeTargets.map((/** @type {any} */ b) => b.id), deduplicated: true };
    }
    for (const plan of dispatchPlans) {
      groupsStore.enqueuePending(plan.operationId, groupId, {
        messageId: appended.message.id, rootRequestId, rootSequence: appended.message.sequence,
        botId: plan.bot.id, sessionId: plan.sessionId, threadId, quotedHistory: plan.quotedHistory,
        triggerText: text, authorName: appended.message.authorName,
      });
    }
    eventBus.emit({ kinds: ['groups'] });
    return { kind: 'direct', appended, dispatchPlans, targetBotIds: activeTargets.map((/** @type {any} */ b) => b.id), deduplicated: false };
  }

  return {
    findGroupMessage,
    driveCoordinatorPhase1,
    prepareCoordinatorDispatch,
    prepareDirectDispatch,
    approveGroupPlan,
    resumeExecutingPlan,
    resumePlanningPhase,
    recordPlanStepResult,
    listActivePlanExecutions,
  };
}
