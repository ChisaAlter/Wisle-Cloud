/**
 * Shared teardown helpers for `deleteBot` and `deleteGroup`, keeping
 * `service.js` and `groups-service.js` modular and within file-length limits.
 */
import fs from 'node:fs';
import { withTransaction } from './db.js';
import {
  readImRoutes,
  readWebhookCredentials,
  teamMemoryPath,
  writeAtomicFile,
  writeImRoutes,
  writeWebhookCredentials,
} from './fs-home.js';
import { IM_ROUTES_SCHEMA_VERSION } from './im-routes.js';

const ACTIVE_EXEC_STATUSES = new Set(['queued', 'spawning', 'running', 'waiting']);

/** @param {any} db @param {string} tableName */
function dbHasTable(db, tableName) {
  if (!db || typeof db.prepare !== 'function') return false;
  try {
    const row = db.prepare("SELECT 1 AS ok FROM sqlite_schema WHERE type = 'table' AND name = ?").get(tableName);
    return Boolean(row?.ok);
  } catch {
    return false;
  }
}

/** @param {any} db @param {string} botId */
export function purgeBotRowsInTransaction(db, botId) {
  const execIfTable = (/** @type {string} */ table, /** @type {string} */ sql, /** @type {any[]} */ ...args) => {
    if (!dbHasTable(db, table)) return;
    db.prepare(sql).run(...args);
  };
  withTransaction(db, () => {
    if (dbHasTable(db, 'bot_items')) {
      execIfTable(
        'bot_item_dependencies',
        'DELETE FROM bot_item_dependencies WHERE item_uid IN (SELECT uid FROM bot_items WHERE owner_bot_id = ?) OR prerequisite_uid IN (SELECT uid FROM bot_items WHERE owner_bot_id = ?)',
        botId,
        botId,
      );
      execIfTable(
        'bot_item_events',
        'DELETE FROM bot_item_events WHERE item_uid IN (SELECT uid FROM bot_items WHERE owner_bot_id = ?)',
        botId,
      );
      execIfTable(
        'bot_item_links',
        'DELETE FROM bot_item_links WHERE item_uid IN (SELECT uid FROM bot_items WHERE owner_bot_id = ?)',
        botId,
      );
      execIfTable(
        'bot_item_reviews',
        'DELETE FROM bot_item_reviews WHERE item_uid IN (SELECT uid FROM bot_items WHERE owner_bot_id = ?)',
        botId,
      );
      if (db.prepare("SELECT 1 FROM pragma_table_info('bot_items') WHERE name = 'parent_uid'").get()) {
        db.prepare(
          'UPDATE bot_items SET parent_uid = NULL WHERE owner_bot_id = ? OR parent_uid IN (SELECT uid FROM bot_items WHERE owner_bot_id = ?)',
        ).run(botId, botId);
      }
      db.prepare('DELETE FROM bot_items WHERE owner_bot_id = ?').run(botId);
    }
    execIfTable('bot_placement_fences', 'DELETE FROM bot_placement_fences WHERE bot_id = ?', botId);
    execIfTable('bot_fenced_cron_claims', 'DELETE FROM bot_fenced_cron_claims WHERE bot_id = ?', botId);
    execIfTable('bot_executions', 'DELETE FROM bot_executions WHERE bot_id = ?', botId);
    execIfTable('bot_wake_outbox', 'DELETE FROM bot_wake_outbox WHERE bot_id = ?', botId);
    execIfTable('memory_fts', "DELETE FROM memory_fts WHERE bot_id = ? OR (scope = 'bot' AND scope_id = ?)", botId, botId);
    execIfTable('memory_index_meta', "DELETE FROM memory_index_meta WHERE bot_id = ? OR (scope = 'bot' AND scope_id = ?)", botId, botId);
    execIfTable('bot_budgets', 'DELETE FROM bot_budgets WHERE bot_id = ?', botId);
    execIfTable('bot_usage_daily', 'DELETE FROM bot_usage_daily WHERE bot_id = ?', botId);
    execIfTable('bot_usage_events', 'DELETE FROM bot_usage_events WHERE bot_id = ?', botId);
    execIfTable('bot_budget_reservations', 'DELETE FROM bot_budget_reservations WHERE bot_id = ?', botId);
    execIfTable('bot_journal_outbox', 'DELETE FROM bot_journal_outbox WHERE bot_id = ?', botId);
    execIfTable('automation_claims', 'DELETE FROM automation_claims WHERE bot_id = ?', botId);
    execIfTable('webhook_events', 'DELETE FROM webhook_events WHERE bot_id = ?', botId);
    execIfTable('tool_wal', 'DELETE FROM tool_wal WHERE bot_id = ?', botId);
    execIfTable('bot_worktrees', 'DELETE FROM bot_worktrees WHERE bot_id = ?', botId);
    execIfTable('crew_adoptions', 'DELETE FROM crew_adoptions WHERE bot_id = ?', botId);
    execIfTable('bot_work', 'DELETE FROM bot_work WHERE bot_id = ?', botId);
    execIfTable('bot_access_requests', 'DELETE FROM bot_access_requests WHERE bot_id = ?', botId);
    execIfTable('bot_requests', 'DELETE FROM bot_requests WHERE from_bot_id = ? OR to_bot_id = ?', botId, botId);
  });
}

/** @param {string} metaRoot @param {string} botId */
export function purgeBotConnectorMetaFiles(metaRoot, botId) {
  const creds = readWebhookCredentials(metaRoot);
  let credsDirty = false;
  for (const [webhookId, entry] of Object.entries(creds)) {
    if (entry?.botId === botId) {
      delete creds[webhookId];
      credsDirty = true;
    }
  }
  if (credsDirty) writeWebhookCredentials(metaRoot, creds);

  const doc = readImRoutes(metaRoot);
  const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
  let routesDirty = false;
  for (const [routeKey, entry] of Object.entries(routes)) {
    if (entry && entry.targetKind !== 'group' && entry.botId === botId) {
      delete routes[routeKey];
      routesDirty = true;
    }
  }
  if (routesDirty) {
    writeImRoutes(metaRoot, {
      version: doc.version ?? 2,
      routes,
      channelSettings: doc.channelSettings && typeof doc.channelSettings === 'object' ? doc.channelSettings : {},
      updatedAt: Date.now(),
    });
  }
}

/** @param {string} filePath @param {string} botId */
export function removeBotKeyFromMetaJson(filePath, botId) {
  if (!fs.existsSync(filePath)) return false;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || !Object.prototype.hasOwnProperty.call(parsed, botId)) {
      return false;
    }
    delete parsed[botId];
    writeAtomicFile(filePath, `${JSON.stringify(parsed, null, 2)}\n`);
    return true;
  } catch {
    return false;
  }
}

/** @param {any} db @param {any} workStore @param {string} botId */
function collectBotDispatchIds(db, workStore, botId) {
  /** @type {Set<string>} */
  const dispatchIds = new Set();
  if (db) {
    try {
      const rows = db.prepare('SELECT dispatch_id FROM bot_worktrees WHERE bot_id = ? AND cleaned_at IS NULL').all(botId);
      for (const r of rows) if (r?.dispatch_id) dispatchIds.add(String(r.dispatch_id));
    } catch { /* Table may not exist in older mock DBs. */ }
  }
  const works = typeof workStore?.listWork === 'function' ? (workStore.listWork({ botId, limit: 500 }) ?? []) : [];
  for (const w of works) if (w?.dispatchId) dispatchIds.add(String(w.dispatchId));
  return dispatchIds;
}

/** @param {any} executionEngine @param {any} workStore @param {string} botId */
async function stopActiveBotExecutions(executionEngine, workStore, botId) {
  if (typeof executionEngine?.stopRemoteExecution !== 'function' || typeof workStore?.listExecutions !== 'function') return 0;
  let stopped = 0;
  for (const exec of workStore.listExecutions({ botId, limit: 500 }) ?? []) {
    if (!exec || !ACTIVE_EXEC_STATUSES.has(String(exec.status ?? ''))) continue;
    try {
      await executionEngine.stopRemoteExecution(exec);
      stopped += 1;
    } catch { /* Best-effort remote worker teardown during bot deletion. */ }
  }
  return stopped;
}

/**
 * Stop active remote/ACP executions and reclaim tracked Git worktrees for a bot
 * BEFORE its SQLite tracking rows (`bot_executions`, `bot_work`, `bot_worktrees`) are purged.
 * @param {{ botId: string, db?: any, workStore?: any, executionEngine?: any, worktreeRunner?: any }} deps
 */
export async function stopActiveExecutionsAndReclaimWorktrees(deps) {
  const { botId, db = null, workStore = null, executionEngine = null, worktreeRunner = null } = deps;
  const stoppedExecutions = await stopActiveBotExecutions(executionEngine, workStore, botId);
  let cleanedWorktrees = 0;
  if (typeof worktreeRunner?.cleanupWorktree === 'function') {
    for (const dispatchId of collectBotDispatchIds(db, workStore, botId)) {
      try {
        const res = await worktreeRunner.cleanupWorktree(dispatchId);
        if (res && res.ok !== false && !res.skipped) cleanedWorktrees += 1;
      } catch { /* Best-effort disk worktree cleanup during bot deletion. */ }
    }
  }
  return { stoppedExecutions, cleanedWorktrees };
}

/** @param {Set<string>} out @param {unknown} value */
function addTrimmedSession(out, value) {
  if (typeof value === 'string' && value.trim()) out.add(value.trim());
}

/** @param {any} db @param {string} groupId @param {Set<string>} out */
function addDbGroupMemberSessions(db, groupId, out) {
  if (!db) return;
  try {
    for (const row of db.prepare("SELECT session_id, record FROM bot_chats WHERE kind = 'group-member'").all()) {
      try {
        if (JSON.parse(String(row.record ?? '{}'))?.groupId === groupId) addTrimmedSession(out, row.session_id);
      } catch { /* ignore malformed row */ }
    }
  } catch { /* ignore if table unavailable */ }
}

/** @param {any} group @param {any} db @param {string} groupId */
function collectGroupMemberSessionIds(group, db, groupId) {
  /** @type {Set<string>} */
  const sessionIds = new Set();
  for (const [key, sid] of Object.entries(group?.memberSessionIds ?? {})) {
    if (!key.startsWith('__')) addTrimmedSession(sessionIds, sid);
  }
  for (const list of Object.values(group?.formerSessionIds ?? {})) {
    if (Array.isArray(list)) list.forEach((sid) => addTrimmedSession(sessionIds, sid));
  }
  addDbGroupMemberSessions(db, groupId, sessionIds);
  return sessionIds;
}

/** @param {string} metaRoot @param {string} groupId @param {any} connectorsService */
function cleanupGroupImRoutes(metaRoot, groupId, connectorsService) {
  if (typeof connectorsService?.cleanupGroupResources === 'function') {
    return connectorsService.cleanupGroupResources(groupId)?.routesRemoved ?? 0;
  }
  if (!metaRoot) return 0;
  const doc = readImRoutes(metaRoot);
  const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
  let routesRemoved = 0;
  for (const [key, entry] of Object.entries(routes)) {
    if (entry?.targetKind === 'group' && entry.groupId === groupId) {
      delete routes[key];
      routesRemoved += 1;
    }
  }
  if (routesRemoved > 0) {
    writeImRoutes(metaRoot, { version: doc.version ?? IM_ROUTES_SCHEMA_VERSION, routes, channelSettings: doc.channelSettings ?? {}, updatedAt: Date.now() });
  }
  return routesRemoved;
}

/** @param {string} metaRoot @param {string} groupId @param {any} memoryService @param {any} db */
function cleanupGroupTeamMemory(metaRoot, groupId, memoryService, db) {
  let removed = false;
  if (metaRoot) {
    try {
      const memFile = teamMemoryPath(metaRoot, groupId);
      if (fs.existsSync(memFile)) { fs.unlinkSync(memFile); removed = true; }
    } catch { /* best-effort */ }
  }
  if (typeof memoryService?.indexTeamMemory === 'function') {
    try { memoryService.indexTeamMemory({ groupId, content: '' }); } catch { /* best-effort */ }
  } else if (db) {
    try {
      withTransaction(db, () => {
        db.prepare("DELETE FROM memory_fts WHERE scope = 'team' AND scope_id = ?").run(groupId);
        db.prepare("DELETE FROM memory_index_meta WHERE scope = 'team' AND scope_id = ?").run(groupId);
      });
    } catch { /* ignore if tables missing */ }
  }
  return removed;
}

/** @param {any} workStore @param {string} groupId @param {any} automationsService */
function cleanupGroupAutomations(workStore, groupId, automationsService) {
  if (typeof workStore?.listAutomations !== 'function' || typeof workStore?.deleteAutomation !== 'function') return 0;
  let removed = 0;
  for (const auto of workStore.listAutomations({}) ?? []) {
    const targetGroup = auto?.groupId ?? auto?.targetGroupId ?? auto?.target?.groupId ?? null;
    if (targetGroup === groupId && workStore.deleteAutomation(auto.id)) removed += 1;
  }
  if (removed > 0) automationsService?.syncFolderWatches?.();
  return removed;
}

/**
 * Clean up orphan resources belonging to a deleted multi-bot group.
 * @param {{ db?: any, metaRoot: string, group: any, botsStore?: any, workStore?: any, memoryService?: any, connectorsService?: any, automationsService?: any }} deps
 */
export function cleanupDeletedGroupResources(deps) {
  const { db = null, metaRoot, group, botsStore = null, workStore = null, memoryService = null, connectorsService = null, automationsService = null } = deps;
  const groupId = String(group?.id ?? '').trim();
  if (!groupId) return { chatsRemoved: 0, routesRemoved: 0, automationsRemoved: 0, teamMemoryRemoved: false };

  let chatsRemoved = 0;
  for (const sid of collectGroupMemberSessionIds(group, db, groupId)) {
    try { workStore?.deleteActsFor?.(sid); } catch { /* best-effort */ }
    if (botsStore?.deleteChat?.(sid)) chatsRemoved += 1;
  }
  const routesRemoved = cleanupGroupImRoutes(metaRoot, groupId, connectorsService);
  const teamMemoryRemoved = cleanupGroupTeamMemory(metaRoot, groupId, memoryService, db);
  const automationsRemoved = cleanupGroupAutomations(workStore, groupId, automationsService);
  return { chatsRemoved, routesRemoved, automationsRemoved, teamMemoryRemoved };
}
