/**
 * Unified Task Deck RPC handlers (`bots.taskDeck.*`) composed into `rpc-router.js`.
 */
import { createTaskDeckService } from './task-deck-service.js';

/** @param {any} p @param {boolean} [allowIdFallback] */
function resolveBotIdParam(p, allowIdFallback = false) {
  const raw = allowIdFallback ? (p?.botId ?? p?.id) : p?.botId;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : '';
}

/**
 * Build RPC handlers for the Floating Right Task Deck and `BotTaskDetailModal`.
 * @param {any} runtime
 * @returns {Record<string, (p: any) => any>}
 */
export function buildTaskDeckRpcHandlers(runtime) {
  const serviceOf = () => {
    if (!runtime.taskDeckService) {
      runtime.taskDeckService = createTaskDeckService(runtime);
    }
    return runtime.taskDeckService;
  };

  return {
    'bots.taskDeck.standing.list': (/** @type {any} */ p) => (
      serviceOf().listStandingTasks(resolveBotIdParam(p, true))
    ),
    'bots.taskDeck.standing.detail': (/** @type {any} */ p) => (
      serviceOf().getStandingTaskDetail(resolveBotIdParam(p), p?.cardId ?? p?.scheduleId ?? p?.id)
    ),
    'bots.taskDeck.standing.toggle': (/** @type {any} */ p) => (
      serviceOf().toggleStandingTask(
        resolveBotIdParam(p),
        p?.cardId ?? p?.scheduleId ?? p?.id,
        p?.enabled,
        p?.expectedUpdatedAt,
      )
    ),
    'bots.taskDeck.standing.runNow': (/** @type {any} */ p) => (
      serviceOf().runStandingTaskNow(resolveBotIdParam(p), p?.cardId ?? p?.scheduleId ?? p?.id, p)
    ),
    'bots.taskDeck.standing.create': (/** @type {any} */ p) => (
      serviceOf().createStandingTask(resolveBotIdParam(p, true), p?.spec ?? p)
    ),
    'bots.taskDeck.standing.delete': (/** @type {any} */ p) => (
      serviceOf().deleteStandingTask(resolveBotIdParam(p), p?.cardId ?? p?.scheduleId ?? p?.id, p?.expectedUpdatedAt)
    ),
    'bots.taskDeck.task.detail': (/** @type {any} */ p) => (
      serviceOf().getTaskDetail(
        resolveBotIdParam(p),
        p?.taskId ?? p?.childSessionId ?? p?.dispatchId ?? p?.executionId ?? p?.id,
        p,
      )
    ),
    'bots.taskDeck.work.diff': (/** @type {any} */ p) => (
      serviceOf().inspectSubagentWorktreeDiff(p ?? {})
    ),
    'bots.taskDeck.work.merge': (/** @type {any} */ p) => (
      serviceOf().mergeSubagentWorktree(p ?? {})
    ),
    'bots.taskDeck.work.discard': (/** @type {any} */ p) => (
      serviceOf().discardSubagentWorktree(p ?? {})
    ),
  };
}
