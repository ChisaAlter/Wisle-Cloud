/**
 * SQLite schema v7 DDL: multi-machine execution metadata, request-id idempotency,
 * offline Turn Parking state (`parked`) & checkpoint columns, and in-flight
 * dispatch budget reservations (`bot_budget_reservations`) with monthly caps.
 */

export const SCHEMA_V7_SQL = `
ALTER TABLE bot_work ADD COLUMN machine_kind TEXT NOT NULL DEFAULT 'local';
ALTER TABLE bot_work ADD COLUMN machine_id TEXT;
ALTER TABLE bot_work ADD COLUMN machine_size TEXT;
ALTER TABLE bot_work ADD COLUMN into_mode TEXT NOT NULL DEFAULT 'new-worktree';
ALTER TABLE bot_work ADD COLUMN parked_reason TEXT;
ALTER TABLE bot_work ADD COLUMN parked_checkpoint_json TEXT;
ALTER TABLE bot_work ADD COLUMN parked_deadline INTEGER;
ALTER TABLE bot_work ADD COLUMN attempt_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE bot_work ADD COLUMN budget_reservation_id TEXT;

CREATE INDEX IF NOT EXISTS idx_bot_work_parked
  ON bot_work(bot_id, parked_deadline) WHERE closed_at IS NULL AND parked_reason IS NOT NULL;

DROP TABLE IF EXISTS bot_executions_v7;
CREATE TABLE bot_executions_v7 (
  execution_id TEXT PRIMARY KEY,
  dispatch_id TEXT NOT NULL UNIQUE,
  bot_id TEXT NOT NULL,
  parent_session_id TEXT NOT NULL,
  worker_session_id TEXT,
  item_uid TEXT,
  attempt_epoch INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL CHECK(state IN ('queued','preparing','running','verifying','parked','succeeded','failed','stopped','canceled')),
  spec_digest TEXT NOT NULL,
  spec_json TEXT NOT NULL,
  cwd TEXT NOT NULL,
  original_cwd TEXT NOT NULL,
  isolated_worktree INTEGER NOT NULL DEFAULT 0,
  repo_root TEXT,
  worktree_path TEXT,
  branch_name TEXT,
  base_sha TEXT,
  tree_digest TEXT,
  receipt_json TEXT,
  error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  settled_at INTEGER,
  request_id TEXT,
  machine_kind TEXT NOT NULL DEFAULT 'local',
  machine_id TEXT,
  machine_size TEXT,
  into_mode TEXT NOT NULL DEFAULT 'new-worktree',
  parked_reason TEXT,
  parked_checkpoint_json TEXT,
  parked_deadline INTEGER,
  budget_reservation_id TEXT
);

INSERT INTO bot_executions_v7 (
  execution_id, dispatch_id, bot_id, parent_session_id, worker_session_id, item_uid,
  attempt_epoch, state, spec_digest, spec_json, cwd, original_cwd, isolated_worktree,
  repo_root, worktree_path, branch_name, base_sha, tree_digest, receipt_json, error,
  created_at, updated_at, settled_at,
  request_id, machine_kind, machine_id, machine_size, into_mode,
  parked_reason, parked_checkpoint_json, parked_deadline, budget_reservation_id
)
SELECT
  execution_id, dispatch_id, bot_id, parent_session_id, worker_session_id, item_uid,
  attempt_epoch, state, spec_digest, spec_json, cwd, original_cwd, isolated_worktree,
  repo_root, worktree_path, branch_name, base_sha, tree_digest, receipt_json, error,
  created_at, updated_at, settled_at,
  NULL, 'local', NULL, NULL,
  CASE WHEN isolated_worktree = 1 THEN 'new-worktree' ELSE 'same-folder' END,
  NULL, NULL, NULL, NULL
FROM bot_executions;

DROP TABLE bot_executions;
ALTER TABLE bot_executions_v7 RENAME TO bot_executions;

CREATE INDEX IF NOT EXISTS idx_bot_executions_bot_state
  ON bot_executions(bot_id, state);
CREATE INDEX IF NOT EXISTS idx_bot_executions_state_updated
  ON bot_executions(state, updated_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_bot_executions_bot_request_id
  ON bot_executions(bot_id, request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bot_executions_parked
  ON bot_executions(state, parked_deadline) WHERE state = 'parked';

CREATE TABLE IF NOT EXISTS bot_budget_reservations (
  reservation_id TEXT PRIMARY KEY,
  bot_id TEXT NOT NULL,
  dispatch_id TEXT NOT NULL UNIQUE,
  reserved_usd REAL NOT NULL,
  settled_usd REAL,
  status TEXT NOT NULL CHECK(status IN ('reserved','settled','released')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bot_budget_reservations_bot_status
  ON bot_budget_reservations(bot_id, status);

ALTER TABLE bot_budgets ADD COLUMN monthly_limit_usd REAL;
`;
