/**
 * Core CRUD store for `bots`, `bot_global_settings`, and `bot_chats`.
 * Composed into `db.js`.
 */

const DEFAULT_GLOBAL_CONFIG = Object.freeze({
  botsEnabled: true,
  hideBotCreatedWorkspaces: true,
  botSidebarView: null,
  petBotId: null,
});

/** @param {unknown} raw @param {any} fallback */
function parseJson(raw, fallback) {
  if (typeof raw !== 'string') return fallback;
  return JSON.parse(raw);
}

/** @param {any} a @param {any} b */
function compareBots(a, b) {
  const hasA = typeof a.sidebarOrder === 'number';
  const hasB = typeof b.sidebarOrder === 'number';
  if (hasA && hasB && a.sidebarOrder !== b.sidebarOrder) {
    return a.sidebarOrder - b.sidebarOrder;
  }
  if (hasA !== hasB) return hasA ? 1 : -1;
  return (b.createdAt ?? 0) - (a.createdAt ?? 0);
}

/** @param {any} chat @param {any} existing @param {string} key @param {any} fallback */
function pickChatField(chat, existing, key, fallback = null) {
  if (chat[key] !== undefined) return chat[key];
  if (existing && existing[key] !== undefined) return existing[key];
  return fallback;
}

/** @param {any} chat @param {any} existing @param {number} now */
function normalizeChatInput(chat, existing, now) {
  if (!chat?.sessionId || !chat?.botId) {
    throw new Error('Chat record requires sessionId and botId');
  }
  const kind = pickChatField(chat, existing, 'kind', 'side');
  const rest = { ...chat };
  for (const key of [
    'sessionId', 'botId', 'kind', 'title', 'origin',
    'externalSource', 'externalId', 'logicalChatId', 'hostRawSessionId',
    'closedAt', 'seenAt', 'createdAt', 'updatedAt',
  ]) {
    delete rest[key];
  }
  const logicalFallback = kind === 'home' ? `home:${chat.botId}` : chat.sessionId;
  return {
    sessionId: chat.sessionId,
    botId: chat.botId,
    kind,
    title: pickChatField(chat, existing, 'title'),
    origin: pickChatField(chat, existing, 'origin', kind),
    externalSource: pickChatField(chat, existing, 'externalSource'),
    externalId: pickChatField(chat, existing, 'externalId'),
    logicalChatId: pickChatField(chat, existing, 'logicalChatId', logicalFallback),
    hostRawSessionId: pickChatField(chat, existing, 'hostRawSessionId', chat.sessionId),
    closedAt: pickChatField(chat, existing, 'closedAt'),
    seenAt: pickChatField(chat, existing, 'seenAt'),
    createdAt: existing?.createdAt ?? (Number.isFinite(chat.createdAt) ? chat.createdAt : now),
    updatedAt: Number.isFinite(chat.updatedAt) ? chat.updatedAt : now,
    rest,
  };
}

/** @param {any} row */
function mapChatRow(row) {
  if (!row) return null;
  const extra = parseJson(row.record, {});
  const logicalFallback = row.kind === 'home' ? `home:${row.bot_id}` : row.session_id;
  return {
    ...extra,
    sessionId: row.session_id,
    botId: row.bot_id,
    kind: row.kind,
    title: row.title ?? null,
    origin: row.origin,
    externalSource: row.external_source ?? null,
    externalId: row.external_id ?? null,
    logicalChatId: row.logical_chat_id ?? extra.logicalChatId ?? logicalFallback,
    hostRawSessionId: row.host_raw_session_id ?? extra.hostRawSessionId ?? row.session_id,
    closedAt: row.closed_at ?? null,
    seenAt: row.seen_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Core CRUD store for `bots`, `bot_global_settings`, and `bot_chats`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{
 *   assertDatabaseWritable: (db: any, code?: string) => void,
 *   isDatabaseReadOnly: (db: any) => boolean,
 *   withTransaction: <T>(db: any, fn: () => T) => T,
 *   touchDatabaseActivity: (db: any) => boolean,
 *   registerTransactionRollbackListener: (db: any, listener: () => void) => void,
 * }} deps
 */
export function buildBotsStore(db, deps) {
  const {
    assertDatabaseWritable,
    isDatabaseReadOnly,
    withTransaction,
    touchDatabaseActivity,
    registerTransactionRollbackListener,
  } = deps;

  const selectBotById = db.prepare('SELECT record FROM bots WHERE id = ?');
  const selectBotByFolder = db.prepare('SELECT record FROM bots WHERE folder = ?');
  const selectBotByName = db.prepare('SELECT record FROM bots WHERE lower(name) = lower(?)');
  const selectAllBots = db.prepare('SELECT record FROM bots');
  const insertBotStmt = db.prepare(
    'INSERT INTO bots (id, folder, name, record, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
  );
  const updateBotStmt = db.prepare(
    'UPDATE bots SET folder = ?, name = ?, record = ?, updated_at = ? WHERE id = ?',
  );
  const deleteBotStmt = db.prepare('DELETE FROM bots WHERE id = ?');

  const selectSettingStmt = db.prepare('SELECT value FROM bot_global_settings WHERE key = ?');
  const selectAllSettingsStmt = db.prepare('SELECT key, value FROM bot_global_settings');
  const upsertSettingStmt = db.prepare(`
    INSERT INTO bot_global_settings (key, value, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `);
  const deleteSettingStmt = db.prepare('DELETE FROM bot_global_settings WHERE key = ?');

  const selectChatStmt = db.prepare('SELECT * FROM bot_chats WHERE session_id = ?');
  const selectChatsByBotStmt = db.prepare(
    'SELECT * FROM bot_chats WHERE bot_id = ? ORDER BY updated_at DESC, created_at DESC',
  );
  const selectOpenChatsByBotStmt = db.prepare(
    'SELECT * FROM bot_chats WHERE bot_id = ? AND closed_at IS NULL ORDER BY updated_at DESC, created_at DESC',
  );
  const chatColumns = new Set(
    db.prepare('PRAGMA table_info(bot_chats)').all().map((/** @type {any} */ col) => String(col.name)),
  );
  const hasV8ChatColumns = chatColumns.has('logical_chat_id') && chatColumns.has('host_raw_session_id');
  const selectExternalChatStmt = db.prepare(
    'SELECT * FROM bot_chats WHERE external_source = ? AND external_id = ? LIMIT 1',
  );
  const selectLogicalChatStmt = hasV8ChatColumns
    ? db.prepare('SELECT * FROM bot_chats WHERE bot_id = ? AND logical_chat_id = ? ORDER BY updated_at DESC LIMIT 1')
    : null;
  const upsertChatStmt = hasV8ChatColumns
    ? db.prepare(`
      INSERT INTO bot_chats (
        session_id, bot_id, kind, title, origin, external_source, external_id,
        logical_chat_id, host_raw_session_id,
        record, closed_at, seen_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(session_id) DO UPDATE SET
        bot_id = excluded.bot_id,
        kind = excluded.kind,
        title = excluded.title,
        origin = excluded.origin,
        external_source = excluded.external_source,
        external_id = excluded.external_id,
        logical_chat_id = excluded.logical_chat_id,
        host_raw_session_id = excluded.host_raw_session_id,
        record = excluded.record,
        closed_at = excluded.closed_at,
        seen_at = excluded.seen_at,
        updated_at = excluded.updated_at
    `)
    : db.prepare(`
      INSERT INTO bot_chats (
        session_id, bot_id, kind, title, origin, external_source, external_id,
        record, closed_at, seen_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(session_id) DO UPDATE SET
        bot_id = excluded.bot_id,
        kind = excluded.kind,
        title = excluded.title,
        origin = excluded.origin,
        external_source = excluded.external_source,
        external_id = excluded.external_id,
        record = excluded.record,
        closed_at = excluded.closed_at,
        seen_at = excluded.seen_at,
        updated_at = excluded.updated_at
    `);
  const markChatSeenStmt = db.prepare(
    'UPDATE bot_chats SET seen_at = ?, updated_at = max(updated_at, ?) WHERE session_id = ?',
  );
  const closeChatStmt = db.prepare(
    'UPDATE bot_chats SET closed_at = ?, updated_at = ? WHERE session_id = ?',
  );
  const deleteChatStmt = db.prepare('DELETE FROM bot_chats WHERE session_id = ?');

  /** @type {Map<string, string> | null} */
  let chatSessionIndex = null;

  registerTransactionRollbackListener(db, () => {
    chatSessionIndex = null;
  });

  /** @param {unknown} value */
  function normalizeChatSessionKey(value) {
    return typeof value === 'string' && value.length > 0 ? value : null;
  }

  function ensureChatSessionIndex() {
    if (chatSessionIndex !== null) return chatSessionIndex;
    /** @type {Map<string, string>} */
    const index = new Map();
    for (const row of selectAllBots.all()) {
      const bot = typeof row.record === 'string' ? parseJson(row.record, null) : null;
      const key = normalizeChatSessionKey(bot?.chatSessionId);
      if (bot?.id && key) {
        index.set(key, String(bot.id));
      }
    }
    chatSessionIndex = index;
    return index;
  }

  /** @param {any} id */
  function getBot(id) {
    const row = selectBotById.get(String(id));
    return row ? parseJson(row.record, null) : null;
  }

  /** @param {any} folder */
  function getBotByFolder(folder) {
    const row = selectBotByFolder.get(String(folder));
    return row ? parseJson(row.record, null) : null;
  }

  /** @param {any} name */
  function getBotByName(name) {
    const row = selectBotByName.get(String(name));
    return row ? parseJson(row.record, null) : null;
  }

  /** @param {string | null | undefined} sessionId */
  function getBotByChatSessionId(sessionId) {
    const key = normalizeChatSessionKey(sessionId);
    if (!key) return null;
    const index = ensureChatSessionIndex();
    const botId = index.get(key);
    if (!botId) return null;
    const bot = getBot(botId);
    if (!bot || bot.chatSessionId !== key) {
      index.delete(key);
      return null;
    }
    return bot;
  }

  function listBots() {
    const rows = selectAllBots.all();
    return rows.map((row) => parseJson(row.record, null)).filter(Boolean).sort(compareBots);
  }

  /** @param {any} bot @param {number} [now] */
  function insertBot(bot, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    if (!bot?.id || !bot?.folder || !bot?.name) {
      throw new Error('Bot record requires id, folder, and name');
    }
    const createdAt = Number.isFinite(bot.createdAt) ? bot.createdAt : now;
    const updatedAt = Number.isFinite(bot.updatedAt) ? bot.updatedAt : createdAt;
    const normalized = { ...bot, createdAt, updatedAt };
    insertBotStmt.run(
      normalized.id,
      normalized.folder,
      normalized.name,
      JSON.stringify(normalized),
      createdAt,
      updatedAt,
    );
    if (chatSessionIndex !== null) {
      const key = normalizeChatSessionKey(normalized.chatSessionId);
      if (key) chatSessionIndex.set(key, String(normalized.id));
    }
    touchDatabaseActivity(db);
    return normalized;
  }

  /** @param {any} id @param {any} patchOrUpdater @param {number} [now] */
  function updateBot(id, patchOrUpdater, now = Date.now()) {
    /** @type {string | null} */
    let prevChatSessionKey = null;
    const next = withTransaction(db, () => {
      const current = getBot(id);
      if (!current) return null;
      prevChatSessionKey = normalizeChatSessionKey(current.chatSessionId);
      const nextRaw = typeof patchOrUpdater === 'function'
        ? patchOrUpdater(structuredClone(current))
        : { ...current, ...patchOrUpdater };
      const updatedAt = Number.isFinite(nextRaw?.updatedAt) && nextRaw.updatedAt !== current.updatedAt
        ? nextRaw.updatedAt
        : now;
      const updated = { ...nextRaw, id: current.id, createdAt: current.createdAt, updatedAt };
      updateBotStmt.run(updated.folder, updated.name, JSON.stringify(updated), updatedAt, current.id);
      return updated;
    });
    if (next && chatSessionIndex !== null) {
      const nextKey = normalizeChatSessionKey(next.chatSessionId);
      const botId = String(next.id);
      if (prevChatSessionKey && prevChatSessionKey !== nextKey && chatSessionIndex.get(prevChatSessionKey) === botId) {
        chatSessionIndex.delete(prevChatSessionKey);
      }
      if (nextKey) {
        chatSessionIndex.set(nextKey, botId);
      }
    }
    return next;
  }

  /** @param {any} id */
  function deleteBot(id) {
    assertDatabaseWritable(db, 'db_read_only');
    const targetId = String(id);
    const info = deleteBotStmt.run(targetId);
    const deleted = Number(info.changes ?? 0) > 0;
    if (deleted && chatSessionIndex !== null) {
      for (const [sid, botId] of chatSessionIndex) {
        if (botId === targetId) chatSessionIndex.delete(sid);
      }
    }
    touchDatabaseActivity(db);
    return deleted;
  }

  /** @param {any} key @param {any} [fallback] */
  function getSetting(key, fallback = undefined) {
    const row = selectSettingStmt.get(String(key));
    return row ? parseJson(row.value, fallback) : fallback;
  }

  /** @param {any} key @param {any} value @param {number} [now] */
  function setSetting(key, value, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    upsertSettingStmt.run(String(key), JSON.stringify(value), now);
    touchDatabaseActivity(db);
    return value;
  }

  /** @param {any} key */
  function deleteSetting(key) {
    assertDatabaseWritable(db, 'db_read_only');
    const info = deleteSettingStmt.run(String(key));
    touchDatabaseActivity(db);
    return Number(info.changes ?? 0) > 0;
  }

  function getAllSettings() {
    /** @type {Record<string, any>} */
    const out = {};
    for (const row of selectAllSettingsStmt.all()) {
      out[String(row.key)] = parseJson(row.value, null);
    }
    return out;
  }

  function getGlobalConfig() {
    const all = getAllSettings();
    return {
      botsEnabled: all.botsEnabled !== false,
      hideBotCreatedWorkspaces: all.hideBotCreatedWorkspaces !== false,
      botSidebarView: all.botSidebarView ?? DEFAULT_GLOBAL_CONFIG.botSidebarView,
      petBotId: all.petBotId ?? DEFAULT_GLOBAL_CONFIG.petBotId,
    };
  }

  /** @param {any} patch @param {number} [now] */
  function updateGlobalConfig(patch, now = Date.now()) {
    return withTransaction(db, () => {
      for (const key of Object.keys(DEFAULT_GLOBAL_CONFIG)) {
        if (Object.prototype.hasOwnProperty.call(patch ?? {}, key)) {
          setSetting(key, patch[key], now);
        }
      }
      return getGlobalConfig();
    });
  }

  /** @param {any} chat @param {number} [now] */
  function upsertChat(chat, now = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const existing = chat?.sessionId ? mapChatRow(selectChatStmt.get(chat.sessionId)) : null;
    const norm = normalizeChatInput(chat, existing, now);
    if (hasV8ChatColumns) {
      upsertChatStmt.run(
        norm.sessionId, norm.botId, norm.kind, norm.title, norm.origin,
        norm.externalSource, norm.externalId, norm.logicalChatId, norm.hostRawSessionId,
        JSON.stringify(norm.rest), norm.closedAt, norm.seenAt, norm.createdAt, norm.updatedAt,
      );
    } else {
      upsertChatStmt.run(
        norm.sessionId, norm.botId, norm.kind, norm.title, norm.origin,
        norm.externalSource, norm.externalId, JSON.stringify(norm.rest),
        norm.closedAt, norm.seenAt, norm.createdAt, norm.updatedAt,
      );
    }
    touchDatabaseActivity(db);
    return mapChatRow(selectChatStmt.get(norm.sessionId));
  }

  /** @param {any} botId @param {any} logicalChatId */
  function findChatByLogicalId(botId, logicalChatId) {
    if (!selectLogicalChatStmt) return null;
    return mapChatRow(selectLogicalChatStmt.get(String(botId), String(logicalChatId)));
  }

  /** @param {any} sessionId */
  function getChat(sessionId) {
    return mapChatRow(selectChatStmt.get(String(sessionId)));
  }

  /** @param {any} botId @param {{ includeClosed?: boolean }} [opts] */
  function listChats(botId, { includeClosed = true } = {}) {
    const stmt = includeClosed ? selectChatsByBotStmt : selectOpenChatsByBotStmt;
    return stmt.all(String(botId)).map(mapChatRow);
  }

  /** @param {any} source @param {any} externalId */
  function findExternalChat(source, externalId) {
    return mapChatRow(selectExternalChatStmt.get(String(source), String(externalId)));
  }

  /** @param {any} sessionId @param {number} [seenAt] */
  function markChatSeen(sessionId, seenAt = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const info = markChatSeenStmt.run(seenAt, seenAt, String(sessionId));
    touchDatabaseActivity(db);
    return Number(info.changes ?? 0) > 0;
  }

  /** @param {any} sessionId @param {number} [closedAt] */
  function closeChat(sessionId, closedAt = Date.now()) {
    assertDatabaseWritable(db, 'db_read_only');
    const info = closeChatStmt.run(closedAt, closedAt, String(sessionId));
    touchDatabaseActivity(db);
    return Number(info.changes ?? 0) > 0;
  }

  /** @param {any} sessionId */
  function deleteChat(sessionId) {
    assertDatabaseWritable(db, 'db_read_only');
    const info = deleteChatStmt.run(String(sessionId));
    touchDatabaseActivity(db);
    return Number(info.changes ?? 0) > 0;
  }

  return {
    get isReadOnly() { return isDatabaseReadOnly(db); },
    getBot,
    getBotByFolder,
    getBotByName,
    getBotByChatSessionId,
    listBots,
    insertBot,
    updateBot,
    deleteBot,
    getSetting,
    setSetting,
    deleteSetting,
    getAllSettings,
    getGlobalConfig,
    updateGlobalConfig,
    upsertChat,
    getChat,
    findChatByLogicalId,
    listChats,
    findExternalChat,
    markChatSeen,
    closeChat,
    deleteChat,
  };
}
