/**
 * Supervisor Round Budget guardrail for Wisle Bot (`dsh-bot`) coordinators.
 *
 * Counts inspection tool rounds on the v2 `dsh-bot` body per turn while keeping
 * management / dispatch / UI operations free (0 rounds):
 * - Parallel tool calls within one assistant message share a single round when
 *   grouped by `stepKey`.
 * - At `remindAt` (default 3; `reviewRemindAt = 4` for review turns) it emits
 *   one concise steer reminder to delegate further exploration via
 *   `bot_delegate(mode="read-only")`.
 * - When `blockEnabled` is true (via option or `DSH_BOT_ROUND_BUDGET_BLOCK=1`),
 *   reaching `blockAt` (default 6) refuses further counted tools for that turn.
 *   Default is warn/steer-only (`blockEnabled = false`).
 */

export const BOT_ROUND_UNCOUNTED_TOOLS = Object.freeze([
  'bot_delegate',
  'bot_work_start',
  'bot_work_list',
  'bot_work_forget',
  'bot_item_add',
  'bot_item_set',
  'bot_item_comment',
  'bot_item_done',
  'bot_item_cancel',
  'bot_item_link',
  'bot_item_list',
  'bot_item_show',
  'bot_decision_append',
  'bot_crew_adopt',
  'bot_send',
  'bot_reply',
  'bot_new_chat',
  'bot_suggest',
  'bot_look_around_set',
  'bot_create_offer',
  'bot_list',
  'bot_chats',
  'bot_list_workspaces',
  'bot_machine_list',
  'ask_user_question',
  'render_ui',
  'todo_write',
  'end_turn',
  'schedule_create',
  'schedule_edit',
  'schedule_list',
  'schedule_view',
]);

const UNCOUNTED_TOOL_SET = new Set(BOT_ROUND_UNCOUNTED_TOOLS);
const DISPATCH_TOOLS = new Set(['bot_delegate', 'bot_work_start']);

export const DEFAULT_BOT_ROUND_REMIND_AT = 3;
export const DEFAULT_BOT_REVIEW_ROUND_REMIND_AT = 4;
export const DEFAULT_BOT_ROUND_BLOCK_AT = 6;

/**
 * Return `true` when `toolName` counts toward the Supervisor inspection round budget.
 * Management, dispatch, Work Item, and UI tools return `false`.
 * @param {unknown} toolName
 * @returns {boolean}
 */
export function isBotRoundCountedTool(toolName) {
  const normalized = String(toolName ?? '').trim().toLowerCase();
  if (!normalized) return false;
  return !UNCOUNTED_TOOL_SET.has(normalized);
}

/** @param {number} rounds @param {boolean} isReviewRound @param {number | null} blockAt */
function buildReminderMessage(rounds, isReviewRound, blockAt) {
  const label = isReviewRound ? '审阅核对' : '当前回合';
  const blockHint = blockAt !== null
    ? `达到 ${blockAt} 轮后本回合将暂停继续直接探查。`
    : '';
  return `[Wisle Round Budget] ${label}已连续执行 ${rounds} 轮只读/探查工具调用。请停止在主对话逐轮深挖，改用 bot_delegate(mode="read-only") 委派隔离 Worker 完成检索或核验，再汇总结论回复用户。${blockHint}`;
}

/** @param {number} rounds @param {number} blockAt */
function buildBlockReason(rounds, blockAt) {
  return `当前回合已达只读/探查轮次上限（${rounds}/${blockAt} 轮）。请改用 bot_delegate(mode="read-only") 委派 Worker 继续探查，或直接基于已有证据回复用户。`;
}

/**
 * Create a per-session Supervisor round-budget controller.
 * @param {{
 *   remindAt?: number,
 *   reviewRemindAt?: number,
 *   blockAt?: number,
 *   blockEnabled?: boolean,
 *   isBlockEnabled?: () => boolean,
 * }} [options]
 */
export function createBotRoundBudgetController(options = {}) {
  const remindAt = Number.isInteger(options.remindAt) && Number(options.remindAt) > 0
    ? Number(options.remindAt)
    : DEFAULT_BOT_ROUND_REMIND_AT;
  const reviewRemindAt = Number.isInteger(options.reviewRemindAt) && Number(options.reviewRemindAt) > 0
    ? Number(options.reviewRemindAt)
    : DEFAULT_BOT_REVIEW_ROUND_REMIND_AT;
  const blockAt = Number.isInteger(options.blockAt) && Number(options.blockAt) > 0
    ? Number(options.blockAt)
    : DEFAULT_BOT_ROUND_BLOCK_AT;

  const isBlockEnabled = () => {
    if (typeof options.isBlockEnabled === 'function') {
      try { return options.isBlockEnabled() === true; } catch { return false; }
    }
    if (options.blockEnabled !== undefined) return options.blockEnabled === true;
    return process.env.DSH_BOT_ROUND_BUDGET_BLOCK === '1';
  };

  /** @type {Map<string, { rounds: number, lastCountedStepKey: string | null, reminderInjected: boolean, blockedCalls: number, dispatched: boolean, isReviewRound: boolean, seenCallKeys: Set<string> }>} */
  const turns = new Map();

  /** @param {string} sessionId */
  function getOrCreate(sessionId) {
    const existing = turns.get(sessionId);
    if (existing) return existing;
    const state = {
      rounds: 0,
      lastCountedStepKey: null,
      reminderInjected: false,
      blockedCalls: 0,
      dispatched: false,
      isReviewRound: false,
      seenCallKeys: new Set(),
    };
    turns.set(sessionId, state);
    return state;
  }

  /**
   * Reset round tracking at the start of a turn.
   * @param {string} sessionId
   * @param {{ isReviewRound?: boolean }} [meta]
   */
  function resetTurn(sessionId, meta = {}) {
    const sid = String(sessionId ?? '').trim();
    if (!sid) return;
    turns.set(sid, {
      rounds: 0,
      lastCountedStepKey: null,
      reminderInjected: false,
      blockedCalls: 0,
      dispatched: false,
      isReviewRound: meta?.isReviewRound === true,
      seenCallKeys: new Set(),
    });
  }

  /** @param {string} sessionId */
  function clearTurn(sessionId) {
    const sid = String(sessionId ?? '').trim();
    if (!sid) return;
    turns.delete(sid);
  }

  /**
   * Evaluate the synchronous tool guard for a v2 Bot coordinator call.
   * Only blocks when `blockEnabled` is true (default is warn/steer-only).
   * @param {string} sessionId
   * @param {string} toolName
   * @param {{ isV2BotBody?: boolean, isWorker?: boolean, stepKey?: string | null }} [ctx]
   */
  function evaluateGuard(sessionId, toolName, ctx = {}) {
    if (!ctx.isV2BotBody || ctx.isWorker) return undefined;
    if (!isBlockEnabled()) return undefined;
    if (!isBotRoundCountedTool(toolName)) return undefined;
    const sid = String(sessionId ?? '').trim();
    if (!sid) return undefined;
    const state = getOrCreate(sid);
    const sameStep = Boolean(ctx.stepKey && state.lastCountedStepKey === ctx.stepKey);
    const nextRound = sameStep ? state.rounds : state.rounds + 1;
    if (nextRound < blockAt) return undefined;
    state.blockedCalls += 1;
    return {
      reason: buildBlockReason(state.rounds, blockAt),
      info: {
        name: 'BotToolGuardError',
        code: 'BOT_ROUND_BUDGET_BLOCKED',
      },
    };
  }

  /** @param {any} state @param {string | null | undefined} stepKey @param {string} dedupeKey */
  function advanceCountedRound(state, stepKey, dedupeKey) {
    if (dedupeKey) state.seenCallKeys.add(dedupeKey);
    const effectiveStepKey = typeof stepKey === 'string' && stepKey.trim() ? stepKey.trim() : null;
    if (!effectiveStepKey || state.lastCountedStepKey !== effectiveStepKey) {
      state.rounds += 1;
      state.lastCountedStepKey = effectiveStepKey;
    }
  }

  /** @param {any} state */
  function maybeBuildReminder(state) {
    const threshold = state.isReviewRound ? reviewRemindAt : remindAt;
    if (state.reminderInjected || state.dispatched || state.rounds < threshold) return null;
    state.reminderInjected = true;
    return buildReminderMessage(state.rounds, state.isReviewRound, isBlockEnabled() ? blockAt : null);
  }

  /**
   * Record a tool invocation start and return a one-shot steer reminder once
   * the threshold is crossed without a dispatch.
   * @param {string} sessionId
   * @param {string} toolName
   * @param {string | null | undefined} stepKey
   * @param {{ isV2BotBody?: boolean, isWorker?: boolean, callId?: string | null }} [ctx]
   * @returns {{ shouldRemind: boolean, rounds: number, dispatched: boolean, message?: string }}
   */
  function recordToolStart(sessionId, toolName, stepKey, ctx = {}) {
    const sid = ctx.isV2BotBody && !ctx.isWorker ? String(sessionId ?? '').trim() : '';
    if (!sid) return { shouldRemind: false, rounds: 0, dispatched: false };
    const state = getOrCreate(sid);
    const normalized = String(toolName ?? '').trim().toLowerCase();
    if (DISPATCH_TOOLS.has(normalized)) {
      state.dispatched = true;
      return { shouldRemind: false, rounds: state.rounds, dispatched: true };
    }
    const dedupeKey = ctx.callId ? String(ctx.callId) : '';
    if (!isBotRoundCountedTool(normalized) || (dedupeKey && state.seenCallKeys.has(dedupeKey))) {
      return { shouldRemind: false, rounds: state.rounds, dispatched: state.dispatched };
    }
    advanceCountedRound(state, stepKey, dedupeKey);
    const message = maybeBuildReminder(state);
    return message
      ? { shouldRemind: true, rounds: state.rounds, dispatched: state.dispatched, message }
      : { shouldRemind: false, rounds: state.rounds, dispatched: state.dispatched };
  }

  /** @param {string} sessionId */
  function getState(sessionId) {
    const sid = String(sessionId ?? '').trim();
    const state = sid ? turns.get(sid) : undefined;
    if (!state) return null;
    return {
      rounds: state.rounds,
      reminderInjected: state.reminderInjected,
      blockedCalls: state.blockedCalls,
      dispatched: state.dispatched,
      isReviewRound: state.isReviewRound,
    };
  }

  return {
    remindAt,
    reviewRemindAt,
    blockAt,
    isBlockEnabled,
    resetTurn,
    clearTurn,
    evaluateGuard,
    recordToolStart,
    getState,
  };
}
