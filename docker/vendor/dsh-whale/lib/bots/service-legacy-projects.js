import path from 'node:path';
import { withTransaction } from './db.js';
import { BotItemError, ITEM_LIMITS } from './items-validation.js';
import { readLegacyProjectJson, resolveBoundWorkspaceContext } from './service-projects.js';

/** @param {any} runtime @param {string} projectId */
function previousTransfers(runtime, projectId) {
  const rows = runtime.db.prepare(`
    SELECT i.uid, i.owner_bot_id, json_extract(l.meta, '$.taskId') AS taskId
    FROM bot_item_links l JOIN bot_items i ON i.uid = l.item_uid
    WHERE l.kind = 'file' AND json_extract(l.meta, '$.legacyProjectId') = ?
  `).all(projectId);
  return new Map(rows.map((/** @type {any} */ r) => [r.taskId, { itemUid: r.uid, ownerBotId: r.owner_bot_id }]));
}

/** @param {any} runtime @param {{botId: string, projectId: string}} params */
export function legacyProjectHistory(runtime, { botId, projectId }) {
  const bot = runtime.botsStore.getBot(botId);
  if (!projectId || bot?.projectId !== projectId) throw new BotItemError('item_changed', 'Linked project changed');
  const project = readLegacyProjectJson(runtime.dshHome, projectId);
  if (!project.exists || project.malformed) throw new BotItemError('not_found', 'Legacy project history unavailable');
  const binding = resolveBoundWorkspaceContext(runtime, bot);
  const previous = previousTransfers(runtime, projectId);
  const file = path.join(runtime.dshHome, 'projects', projectId, 'project.json');
  const tasks = (project.tasks ?? []).filter((/** @type {any} */ task) => typeof task?.id === 'string' && task.id)
    .map((/** @type {any} */ task) => ({
      id: task.id, title: String(task.title || task.id), status: String(task.status || 'queued'),
      closed: task.resolved === true || ['done', 'resolved'].includes(task.status),
      brief: String(task.brief || ''), output: String(task.output || ''), childName: String(task.childName || ''),
      verification: String(task.verificationReceipt?.verification || task.verification || ''),
      evidence: String(task.verificationReceipt?.tail || ''),
      pendingNotes: Array.isArray(task.pendingNotes) ? task.pendingNotes.filter((/** @type {unknown} */ note) => typeof note === 'string' && note.trim()) : [],
      comments: Array.isArray(task.comments) ? task.comments.map((/** @type {any} */ c) => String(c?.text || '')).filter(Boolean) : [],
      ...previous.get(task.id),
    }));
  return { projectId, title: project.title, goal: project.goal, file, tasks, canContinue: Boolean(binding?.path && bot.chatSessionId) };
}

/** Keep the linked original intact when a legacy report exceeds the current item limit.
 * @param {string} value @param {number} limit
 */
function excerpt(value, limit) {
  return value.length <= limit ? value : value.slice(0, limit - 1).replace(/[\uD800-\uDBFF]$/u, '') + '…';
}

/** Old observations belong in the brief, never in a new execution's verification receipt.
 * @param {string} title @param {any} task
 */
function transferBrief(title, task) {
  const parts = [
    `Project: ${title} / ${task.id} (${task.status})`,
    task.pendingNotes.length && `待跟进：\n${task.pendingNotes.join('\n')}`,
    task.brief,
    task.output,
    task.verification && `原验证记录（历史）：${task.verification}`,
    task.evidence,
    task.comments.length && `原任务留言：\n${task.comments.join('\n')}`,
  ];
  return excerpt(parts.filter(Boolean).join('\n\n'), ITEM_LIMITS.description);
}

/** @param {any} runtime @param {any} params @param {any} principal */
export function continueLegacyTask(runtime, params, principal) {
  const { botId, projectId, taskId } = params;
  return withTransaction(runtime.db, () => {
    const history = legacyProjectHistory(runtime, { botId, projectId });
    const task = history.tasks.find((/** @type {any} */ row) => row.id === taskId);
    if (!task) throw new BotItemError('not_found', 'Legacy task not found');
    if (task.itemUid) return { item: runtime.itemsStore.get(task.itemUid), deduplicated: true };
    if (task.closed) throw new BotItemError('legacy_task_closed', 'Legacy task is already resolved');
    if (!history.canContinue) throw new BotItemError('needs_rebind', 'Check the project folder and teammate home conversation');
    const chatId = runtime.botsStore.getBot(botId).chatSessionId;
    return runtime.itemsStore.applyItemCommand({
      type: 'create', ownerBotId: botId, chatId, status: 'planned', title: excerpt(task.title, ITEM_LIMITS.title),
      source: { kind: 'home', title: history.title },
      description: transferBrief(history.title, task),
      links: [{ kind: 'file', ref: history.file, meta: { legacyProjectId: projectId, taskId } }],
    }, principal);
  });
}
