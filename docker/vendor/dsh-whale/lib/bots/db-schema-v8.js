/**
 * SQLite schema v8 DDL: cross-host logical chat mapping on `bot_chats`,
 * durable placement fencing (`bot_placement_fences`), and cross-epoch
 * stable cron slot deduplication (`bot_fenced_cron_claims`).
 */

export const SCHEMA_V8_SQL = `
ALTER TABLE bot_chats ADD COLUMN logical_chat_id TEXT;
ALTER TABLE bot_chats ADD COLUMN host_raw_session_id TEXT;

UPDATE bot_chats
SET host_raw_session_id = session_id
WHERE host_raw_session_id IS NULL;

UPDATE bot_chats
SET logical_chat_id = CASE
  WHEN kind = 'home' THEN 'home:' || bot_id
  ELSE session_id
END
WHERE logical_chat_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_bot_chats_logical
  ON bot_chats(bot_id, logical_chat_id) WHERE logical_chat_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bot_chats_host_raw
  ON bot_chats(bot_id, host_raw_session_id) WHERE host_raw_session_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS bot_placement_fences (
  bot_id TEXT PRIMARY KEY,
  active_host_kind TEXT NOT NULL DEFAULT 'local',
  active_host_id TEXT NOT NULL DEFAULT 'local',
  target_instance_id TEXT,
  lease_epoch INTEGER NOT NULL DEFAULT 1,
  frozen_operation_id TEXT,
  retired INTEGER NOT NULL DEFAULT 0,
  current_root_digest TEXT,
  snapshot_revision INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bot_placement_fences_state
  ON bot_placement_fences(retired, frozen_operation_id, updated_at);

CREATE TABLE IF NOT EXISTS bot_fenced_cron_claims (
  bot_id TEXT NOT NULL,
  automation_id TEXT NOT NULL,
  slot_at INTEGER NOT NULL,
  lease_epoch INTEGER NOT NULL,
  claim_id TEXT NOT NULL,
  claimed_at INTEGER NOT NULL,
  PRIMARY KEY (bot_id, automation_id, slot_at)
);
CREATE INDEX IF NOT EXISTS idx_bot_fenced_cron_claims_epoch
  ON bot_fenced_cron_claims(bot_id, lease_epoch, claimed_at DESC);
`;
