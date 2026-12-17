/**
 * Unified SQLite storage engine for WhaleIsle Bots (`$DSH_HOME/data/bots/bots.db`).
 * Built exclusively on Node 24's built-in `node:sqlite` (`DatabaseSync`).
 *
 * Hosts all bot domains in one WAL database with versioned migrations:
 * - Core registry, global settings, and chats (`bots`, `bot_global_settings`, `bot_chats`)
 * - Work items (`bot_items`, `bot_item_links`, `bot_item_events`)
 * - Bot groups (`bot_groups`, `bot_group_messages`, `bot_group_operations`,
 *   `bot_group_pending`, `bot_group_worker_operations`, `bot_group_sidebar`)
 * - Orchestration, automations & access (`bot_requests`, `bot_conversation_acts_for`,
 *   `bot_run_resends`, `bot_request_outcomes`, `bot_work`, `bot_automations`,
 *   `bot_access_requests`)
 */
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  SCHEMA_GROUPS_SQL,
  SCHEMA_V1_SQL,
  SCHEMA_V2_SQL,
  SCHEMA_V3_SQL,
  SCHEMA_V4_SQL,
  SCHEMA_V5_SQL,
  SCHEMA_V6_SQL,
  SCHEMA_V7_SQL,
  SCHEMA_V8_SQL,
} from './db-schema.js';
import { buildBotsStore } from './db-bots-store.js';
import { initHostBootMetaInTx, readHostBootMeta, reconcilePublishingReviews } from './db-startup.js';

export const BOTS_SCHEMA_VERSION = 8;
export const BOTS_SHRINK_MEMORY_IDLE_MS = 10_000;

const BUSY_TIMEOUT_MS = 5_000;
const SQLITE_BUSY = 5;
const WAL_WAIT = new Int32Array(new SharedArrayBuffer(4));

export { readHostBootMeta as getHostBootMeta, reconcilePublishingReviews };

const txDepthMap = new WeakMap();
/** @type {WeakMap<DatabaseSync, Set<() => void>>} */
const txRollbackListenersMap = new WeakMap();
const readOnlyDbMap = new WeakMap();
const reconcilingDbMap = new WeakMap();
const bootMetaMap = new WeakMap();
const shrinkSchedulerMap = new WeakMap();

/**
 * Register a callback invoked whenever `withTransaction` rolls back on `db`.
 * @param {DatabaseSync} db
 * @param {() => void} listener
 */
function registerTransactionRollbackListener(db, listener) {
  let listeners = txRollbackListenersMap.get(db);
  if (!listeners) {
    listeners = new Set();
    txRollbackListenersMap.set(db, listeners);
  }
  listeners.add(listener);
}

/** @param {DatabaseSync} db */
function notifyTransactionRollback(db) {
  const listeners = txRollbackListenersMap.get(db);
  if (!listeners) return;
  for (const listener of listeners) {
    listener();
  }
}

export class BotsDbReadOnlyError extends Error {
  /**
   * @param {string} [code]
   * @param {string} [message]
   * @param {Record<string, any>} [data]
   */
  constructor(
    code = 'db_read_only',
    message = 'Database schema is newer than this version of Wisle and was opened read-only.',
    data = undefined,
  ) {
    super(message);
    this.name = 'BotsDbReadOnlyError';
    this.code = code;
    if (data !== undefined) this.data = data;
  }
}

/** @param {DatabaseSync} db */
export function isDatabaseReadOnly(db) {
  if (!db) return false;
  const cached = readOnlyDbMap.get(db);
  if (cached !== undefined) return cached.readOnly === true;
  try {
    const version = readUserVersion(db);
    if (version > BOTS_SCHEMA_VERSION) {
      readOnlyDbMap.set(db, { readOnly: true, schemaVersion: version });
      return true;
    }
  } catch {
    // Ignore pragma read errors on closed handles.
  }
  return false;
}

/** @param {DatabaseSync} db */
export function isDatabaseReconciling(db) {
  return Boolean(db && reconcilingDbMap.get(db) === true);
}

/** @param {DatabaseSync} db */
export function getDatabaseBootMeta(db) {
  if (!db) return { localNodeId: null, bootEpoch: null };
  return bootMetaMap.get(db) ?? readHostBootMeta(db);
}

/**
 * Guard write operations when a database is read-only or awaiting startup publish reconciliation.
 * @param {DatabaseSync} db
 * @param {string} [code]
 */
export function assertDatabaseWritable(db, code = 'db_read_only') {
  if (isDatabaseReconciling(db)) {
    throw new BotsDbReadOnlyError(
      'db_reconciling',
      'Database writes are blocked until hanging publishing reviews finish startup reconciliation.',
      { reconciling: true },
    );
  }
  if (!isDatabaseReadOnly(db)) return;
  const meta = readOnlyDbMap.get(db);
  throw new BotsDbReadOnlyError(
    code,
    `Database schema v${meta?.schemaVersion ?? 'unknown'} is newer than supported v${BOTS_SCHEMA_VERSION}; writes are disabled in read-only mode.`,
    { schemaVersion: meta?.schemaVersion ?? null, supportedVersion: BOTS_SCHEMA_VERSION },
  );
}

/** @param {string} dshHome */
export function botsDbPath(dshHome) {
  if (!dshHome) throw new Error('dshHome is required to resolve bots.db path');
  return path.join(dshHome, 'data', 'bots', 'bots.db');
}

const MIGRATIONS = [
  { version: 1, sql: SCHEMA_V1_SQL },
  { version: 2, sql: SCHEMA_V2_SQL },
  { version: 3, sql: SCHEMA_V3_SQL },
  { version: 4, sql: SCHEMA_V4_SQL },
  { version: 5, sql: SCHEMA_V5_SQL },
  { version: 6, sql: SCHEMA_V6_SQL },
  { version: 7, sql: SCHEMA_V7_SQL },
  { version: 8, sql: SCHEMA_V8_SQL },
];

/**
 * Notify the idle memory-shrink scheduler associated with `db`, if any.
 * @param {DatabaseSync} db
 * @returns {boolean}
 */
export function touchDatabaseActivity(db) {
  const scheduler = db ? shrinkSchedulerMap.get(db) : null;
  return scheduler ? scheduler.touchActivity() : false;
}

/**
 * Create a debounced idle `PRAGMA shrink_memory` scheduler for an open database handle.
 * @param {DatabaseSync} conn
 * @param {{ isReadOnly: boolean, idleMs: number, onShrinkMemory?: () => void }} options
 */
function createShrinkMemoryScheduler(conn, { isReadOnly, idleMs, onShrinkMemory }) {
  /** @type {ReturnType<typeof setTimeout> | null} */
  let timer = null;
  let closed = false;

  function clear() {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function touchActivity() {
    if (closed || isReadOnly || isDatabaseReadOnly(conn)) {
      return false;
    }
    clear();
    timer = setTimeout(() => {
      timer = null;
      if (closed || isReadOnly || isDatabaseReadOnly(conn)) return;
      if ((txDepthMap.get(conn) ?? 0) > 0) return;
      try {
        conn.exec('PRAGMA shrink_memory');
        if (typeof onShrinkMemory === 'function') {
          onShrinkMemory();
        }
      } catch {
        // Ignore shrink errors if handle closed concurrently.
      }
    }, idleMs);
    if (typeof timer?.unref === 'function') {
      timer.unref();
    }
    return true;
  }

  function close() {
    closed = true;
    clear();
  }

  return { touchActivity, close };
}

/**
 * Run `fn` inside an atomic transaction (supports nested calls via savepoints).
 * @template T
 * @param {DatabaseSync} db
 * @param {() => T} fn
 * @param {{ readOnlyCode?: string }} [options]
 * @returns {T}
 */
export function withTransaction(db, fn, options = {}) {
  assertDatabaseWritable(db, options.readOnlyCode ?? 'db_read_only');
  const depth = txDepthMap.get(db) ?? 0;
  const savepoint = `sp_bots_${depth + 1}`;
  if (depth === 0) {
    db.exec('BEGIN IMMEDIATE');
  } else {
    db.exec(`SAVEPOINT ${savepoint}`);
  }
  txDepthMap.set(db, depth + 1);
  let committed = false;
  try {
    const result = fn();
    if (depth === 0) {
      db.exec('COMMIT');
      committed = true;
    } else {
      db.exec(`RELEASE SAVEPOINT ${savepoint}`);
    }
    return result;
  } catch (error) {
    rollbackQuietly(db, depth, savepoint);
    notifyTransactionRollback(db);
    throw error;
  } finally {
    if (depth === 0) {
      txDepthMap.delete(db);
      if (committed) {
        touchDatabaseActivity(db);
      }
    } else {
      txDepthMap.set(db, depth);
    }
  }
}

/**
 * @param {DatabaseSync} db
 * @param {number} depth
 * @param {string} savepoint
 */
function rollbackQuietly(db, depth, savepoint) {
  try {
    if (depth === 0) {
      db.exec('ROLLBACK');
    } else {
      db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}`);
      db.exec(`RELEASE SAVEPOINT ${savepoint}`);
    }
  } catch {
    // Rollback may fail if SQLite already aborted the transaction.
  }
}

/** @param {DatabaseSync} db */
function readUserVersion(db) {
  const row = db.prepare('PRAGMA user_version').get();
  return Number(row?.user_version ?? 0);
}

/**
 * The caller holds the write lock. A second connection sees the last committed
 * schema, including WAL pages. Copying the .db file alone would lose them.
 * @param {string} targetPath
 * @param {number} version
 */
function snapshotBeforeUpgrade(targetPath, version) {
  const file = `${targetPath}.before-v${BOTS_SCHEMA_VERSION}-v${version}-${randomUUID()}.db`;
  const source = new DatabaseSync(targetPath, { readOnly: true });
  try {
    source.prepare('VACUUM INTO ?').run(file);
    const snapshot = new DatabaseSync(file, { readOnly: true });
    try {
      if (readUserVersion(snapshot) !== version || snapshot.prepare('PRAGMA quick_check').get()?.quick_check !== 'ok') {
        throw new Error('Could not verify the pre-upgrade bots database');
      }
    } finally { snapshot.close(); }
    return file;
  } catch (error) {
    fs.rmSync(file, { force: true });
    throw error;
  } finally { source.close(); }
}

/**
 * Acquire `BEGIN IMMEDIATE` BEFORE reading `PRAGMA user_version` and computing `pending`
 * so concurrent startups serialize cleanly without colliding on DDL.
 * @param {DatabaseSync} db
 * @param {string} targetPath
 * @param {{ bootEpoch?: string }} [options]
 */
function runMigrations(db, targetPath, options = {}) {
  const preVersion = readUserVersion(db);
  if (preVersion > BOTS_SCHEMA_VERSION) {
    readOnlyDbMap.set(db, { readOnly: true, schemaVersion: preVersion });
    db.exec('PRAGMA query_only = ON');
    return { isReadOnly: true, schemaVersion: preVersion, localNodeId: null, bootEpoch: null, migrationBackupPath: null };
  }

  db.exec('BEGIN IMMEDIATE');
  let committed = false;
  let migrationBackupPath = null;
  try {
    const current = readUserVersion(db);
    if (current > BOTS_SCHEMA_VERSION) {
      db.exec('ROLLBACK');
      readOnlyDbMap.set(db, { readOnly: true, schemaVersion: current });
      db.exec('PRAGMA query_only = ON');
      return { isReadOnly: true, schemaVersion: current, localNodeId: null, bootEpoch: null, migrationBackupPath: null };
    }
    const pending = MIGRATIONS.filter((migration) => migration.version > current);
    if (pending.length && current > 0 && targetPath !== ':memory:') {
      migrationBackupPath = snapshotBeforeUpgrade(targetPath, current);
    }
    for (const migration of pending) {
      db.exec(migration.sql);
      db.exec(`PRAGMA user_version = ${migration.version}`);
    }
    const finalVersion = readUserVersion(db);
    // Some early databases recorded v1 before group storage was included.
    if (current > 0 && !db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'bot_group_messages'").get()) {
      db.exec(SCHEMA_GROUPS_SQL);
    }
    // Existing v7 databases also serve the cross-group inbox and per-file FTS sync.
    // Keep their scans proportional to pending approvals / a single file.
    db.exec(`CREATE INDEX IF NOT EXISTS idx_bot_group_pending_plans ON bot_group_messages(sequence)
      WHERE json_extract(record, '$.planGate.status') = 'awaiting_approval'`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_memory_meta_scope_file ON memory_index_meta(scope, scope_id, source_file)');
    const bootMeta = finalVersion >= 6
      ? initHostBootMetaInTx(db, options.bootEpoch)
      : { localNodeId: null, bootEpoch: null };
    db.exec('COMMIT');
    committed = true;
    readOnlyDbMap.set(db, { readOnly: false, schemaVersion: finalVersion });
    bootMetaMap.set(db, bootMeta);
    return { isReadOnly: false, schemaVersion: finalVersion, migrationBackupPath, ...bootMeta };
  } catch (error) {
    if (!committed) {
      // Never discard the recovery copy if SQLite cannot confirm rollback.
      try {
        db.exec('ROLLBACK');
        if (migrationBackupPath) fs.rmSync(migrationBackupPath, { force: true });
      } catch { /* preserve the original migration error */ }
    }
    throw error;
  }
}

/**
 * Parse `openBotsDatabase` path and options safely.
 * @param {string | {
 *   dbPath?: string,
 *   dshHome?: string,
 *   shrinkIdleMs?: number,
 *   onShrinkMemory?: () => void,
 *   bootEpoch?: string,
 *   deferReconcile?: boolean,
 *   resolveTargetOid?: (review: any) => any,
 * }} pathOrOptions
 */
function resolveOpenOptions(pathOrOptions) {
  const opts = typeof pathOrOptions === 'object' && pathOrOptions !== null ? pathOrOptions : {};
  const targetPath = typeof pathOrOptions === 'string'
    ? pathOrOptions
    : (opts.dbPath || botsDbPath(opts.dshHome ?? ''));
  if (!targetPath) {
    throw new Error('openBotsDatabase requires a dbPath or dshHome');
  }
  const rawIdleMs = opts.shrinkIdleMs;
  const shrinkIdleMs = typeof rawIdleMs === 'number' && Number.isFinite(rawIdleMs) && rawIdleMs > 0
    ? rawIdleMs
    : BOTS_SHRINK_MEMORY_IDLE_MS;
  return {
    targetPath,
    shrinkIdleMs,
    onShrinkMemory: typeof opts.onShrinkMemory === 'function' ? opts.onShrinkMemory : undefined,
    bootEpoch: typeof opts.bootEpoch === 'string' ? opts.bootEpoch : undefined,
    deferReconcile: opts.deferReconcile === true,
    resolveTargetOid: typeof opts.resolveTargetOid === 'function' ? opts.resolveTargetOid : undefined,
  };
}

/** @param {DatabaseSync | undefined} db */
function cleanupDatabaseHandle(db) {
  if (!db) return;
  shrinkSchedulerMap.get(db)?.close();
  shrinkSchedulerMap.delete(db);
  txDepthMap.delete(db);
  txRollbackListenersMap.delete(db);
  readOnlyDbMap.delete(db);
  reconcilingDbMap.delete(db);
  bootMetaMap.delete(db);
  try { db.close(); } catch { /* Best-effort close on failed open. */ }
}

/**
 * SQLite can skip its busy handler when two openers upgrade the journal lock.
 * Wait only for this pragma, before any migration or boot metadata write.
 * @param {DatabaseSync} db
 */
function enableWal(db) {
  const deadline = performance.now() + BUSY_TIMEOUT_MS;
  for (;;) {
    try {
      db.exec('PRAGMA journal_mode = WAL');
      return;
    } catch (error) {
      const remaining = deadline - performance.now();
      const code = /** @type {{ errcode?: number }} */ (error).errcode;
      if (typeof code !== 'number' || (code & 0xff) !== SQLITE_BUSY || remaining <= 0) throw error;
      Atomics.wait(WAL_WAIT, 0, 0, Math.min(10, remaining));
    }
  }
}

/**
 * Open a read-only probe when an existing file has a newer schema, or open read-write,
 * configure PRAGMAs, run lock-serialized migrations, and reconcile hanging publishes.
 * @param {string} targetPath
 * @param {{ bootEpoch?: string, deferReconcile?: boolean, resolveTargetOid?: (review: any) => any }} opts
 */
function openDatabaseConnection(targetPath, opts) {
  if (targetPath !== ':memory:' && fs.existsSync(targetPath)) {
    const probe = new DatabaseSync(targetPath, { readOnly: true });
    let existingVersion = 0;
    try {
      probe.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}`);
      existingVersion = readUserVersion(probe);
    } catch (err) {
      try { probe.close(); } catch { /* Best-effort close on probe failure. */ }
      throw err;
    }
    if (existingVersion > BOTS_SCHEMA_VERSION) {
      probe.exec('PRAGMA query_only = ON');
      readOnlyDbMap.set(probe, { readOnly: true, schemaVersion: existingVersion });
      return {
        db: probe,
        isReadOnly: true,
        schemaVersion: existingVersion,
        migrationBackupPath: null,
        localNodeId: null,
        bootEpoch: null,
        reconciliation: { complete: true, reconciled: [], unresolved: [] },
      };
    }
    probe.close();
  }

  const db = new DatabaseSync(targetPath);
  try {
    // Use a single wait budget for WAL activation, then let SQLite handle ordinary contention.
    if (targetPath !== ':memory:') enableWal(db);
    db.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}`);
    if (targetPath !== ':memory:') {
      db.exec('PRAGMA synchronous = FULL');
    }
    db.exec('PRAGMA foreign_keys = ON');
    const migrated = runMigrations(db, targetPath, { bootEpoch: opts.bootEpoch });
    let reconciliation = { complete: true, reconciled: /** @type {any[]} */ ([]), unresolved: /** @type {any[]} */ ([]) };
    if (!migrated.isReadOnly && migrated.schemaVersion >= 6) {
      const pendingCount = Number(
        db.prepare("SELECT count(*) AS cnt FROM bot_item_reviews WHERE phase = 'publishing'").get()?.cnt ?? 0,
      );
      if (pendingCount > 0) {
        reconcilingDbMap.set(db, true);
        if (!opts.deferReconcile) {
          reconciliation = reconcilePublishingReviews(db, { resolveTargetOid: opts.resolveTargetOid });
          if (reconciliation.complete) reconcilingDbMap.delete(db);
        } else {
          reconciliation = { complete: false, reconciled: [], unresolved: [{ reason: 'deferred' }] };
        }
      }
    }
    return {
      db,
      isReadOnly: migrated.isReadOnly,
      schemaVersion: migrated.schemaVersion,
      migrationBackupPath: migrated.migrationBackupPath ?? null,
      localNodeId: migrated.localNodeId,
      bootEpoch: migrated.bootEpoch,
      reconciliation,
    };
  } catch (error) {
    cleanupDatabaseHandle(db);
    throw error;
  }
}

/**
 * Open and migrate the bots SQLite database.
 * @param {string | {
 *   dbPath?: string,
 *   dshHome?: string,
 *   shrinkIdleMs?: number,
 *   onShrinkMemory?: () => void,
 *   bootEpoch?: string,
 *   deferReconcile?: boolean,
 *   resolveTargetOid?: (review: any) => any,
 * }} pathOrOptions
 */
export function openBotsDatabase(pathOrOptions) {
  const openOpts = resolveOpenOptions(pathOrOptions);
  const { targetPath, shrinkIdleMs, onShrinkMemory } = openOpts;
  if (targetPath !== ':memory:') {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  }

  const conn = openDatabaseConnection(targetPath, openOpts);
  const { db, isReadOnly, schemaVersion, localNodeId, bootEpoch, reconciliation } = conn;
  try {
    const scheduler = createShrinkMemoryScheduler(db, { isReadOnly, idleMs: shrinkIdleMs, onShrinkMemory });
    shrinkSchedulerMap.set(db, scheduler);
    const bots = createBotsStore(db);
    return {
      db,
      dbPath: targetPath,
      migrationBackupPath: conn.migrationBackupPath ?? null,
      bots,
      isReadOnly,
      schemaVersion,
      localNodeId,
      bootEpoch,
      reconciliation,
      reconcilePublishing(reconcileOpts = {}) {
        if (isReadOnly) return { complete: true, reconciled: [], unresolved: [] };
        const res = reconcilePublishingReviews(db, reconcileOpts);
        if (res.complete) reconcilingDbMap.delete(db);
        else reconcilingDbMap.set(db, true);
        return res;
      },
      touchActivity() { return scheduler.touchActivity(); },
      /** @template T @param {() => T} fn */
      transaction(fn) { return withTransaction(db, fn); },
      close() {
        scheduler.close();
        shrinkSchedulerMap.delete(db);
        txDepthMap.delete(db);
        txRollbackListenersMap.delete(db);
        readOnlyDbMap.delete(db);
        reconcilingDbMap.delete(db);
        bootMetaMap.delete(db);
        db.close();
      },
    };
  } catch (error) {
    cleanupDatabaseHandle(db);
    throw error;
  }
}

/**
 * Core CRUD store for `bots`, `bot_global_settings`, and `bot_chats`.
 * @param {DatabaseSync} db
 */
export function createBotsStore(db) {
  return buildBotsStore(db, {
    assertDatabaseWritable,
    isDatabaseReadOnly,
    withTransaction,
    touchDatabaseActivity,
    registerTransactionRollbackListener,
  });
}
