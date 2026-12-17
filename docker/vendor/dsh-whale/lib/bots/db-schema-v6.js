/**
 * SQLite schema v6 DDL: zero-trust Work Items state machine, DAG dependencies,
 * two-phase publish reviews, idempotent command receipts, journal outbox,
 * host boot metadata, crew adoption epochs, link metadata, and integrity triggers.
 */

export const SCHEMA_V6_SQL = `
CREATE TABLE IF NOT EXISTS bot_host_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO bot_host_meta (key, value)
VALUES ('local_node_id', lower(hex(randomblob(16))));

DROP TABLE IF EXISTS bot_items_v6;
CREATE TABLE bot_items_v6 (
  uid TEXT PRIMARY KEY,
  number INTEGER NOT NULL UNIQUE,
  owner_bot_id TEXT NOT NULL,
  chat_id TEXT NOT NULL,
  source TEXT NOT NULL,
  made_by TEXT,
  title TEXT NOT NULL,
  description TEXT,
  done_means TEXT,
  status TEXT NOT NULL CHECK(status IN ('planned', 'working', 'review', 'needs_you', 'waiting', 'done', 'canceled')),
  question_event INTEGER,
  close_note TEXT,
  version INTEGER NOT NULL,
  last_event_id INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  closed_at INTEGER,
  others_last_event_id INTEGER NOT NULL DEFAULT 0,
  snoozed_until INTEGER,
  wait_note TEXT,
  wait_until INTEGER,
  wait_checked_at INTEGER,
  assignee_kind TEXT NOT NULL DEFAULT 'bot' CHECK(assignee_kind IN ('bot', 'owner')),
  node_kind TEXT NOT NULL DEFAULT 'task' CHECK(node_kind IN ('task', 'group')),
  parent_uid TEXT REFERENCES bot_items_v6(uid) ON DELETE RESTRICT,
  offered_session_id TEXT,
  executor_ref TEXT,
  execution_fence INTEGER NOT NULL DEFAULT 0 CHECK(execution_fence >= 0),
  lease_until INTEGER,
  lease_boot_epoch TEXT,
  accepted_review_uid TEXT,
  legacy_done INTEGER NOT NULL DEFAULT 0 CHECK(legacy_done IN (0, 1)),
  origin_node_id TEXT NOT NULL DEFAULT '',
  sync_meta TEXT
);

INSERT INTO bot_items_v6 (
  uid, number, owner_bot_id, chat_id, source, made_by, title, description, done_means,
  status, question_event, close_note, version, last_event_id, last_activity_at,
  created_at, updated_at, closed_at, others_last_event_id, snoozed_until,
  wait_note, wait_until, wait_checked_at, assignee_kind,
  node_kind, parent_uid, offered_session_id, executor_ref, execution_fence,
  lease_until, lease_boot_epoch, accepted_review_uid, legacy_done, origin_node_id, sync_meta
)
SELECT
  uid, number, owner_bot_id, chat_id, source, made_by, title, description, done_means,
  -- Progress belongs to the item. A new worker must acquire its own lease.
  status,
  question_event, close_note, version, last_event_id, last_activity_at,
  created_at, updated_at, closed_at, others_last_event_id, snoozed_until,
  wait_note, wait_until, wait_checked_at, assignee_kind,
  'task', NULL, NULL, NULL, 0,
  NULL, NULL, NULL,
  CASE WHEN status = 'done' THEN 1 ELSE 0 END,
  (SELECT value FROM bot_host_meta WHERE key = 'local_node_id'),
  NULL
FROM bot_items;

DROP TABLE bot_items;
ALTER TABLE bot_items_v6 RENAME TO bot_items;

CREATE INDEX IF NOT EXISTS idx_bot_items_owner_open
  ON bot_items(owner_bot_id, status, last_activity_at DESC);
CREATE INDEX IF NOT EXISTS idx_bot_items_needs_you
  ON bot_items(owner_bot_id, last_activity_at, snoozed_until) WHERE status = 'needs_you';
CREATE INDEX IF NOT EXISTS idx_bot_items_needs_you_covering
  ON bot_items(owner_bot_id, last_activity_at, snoozed_until, uid, number, title) WHERE status = 'needs_you';
CREATE INDEX IF NOT EXISTS idx_bot_items_working
  ON bot_items(owner_bot_id, last_activity_at DESC) WHERE status = 'working';
CREATE INDEX IF NOT EXISTS idx_bot_items_review
  ON bot_items(owner_bot_id, last_activity_at DESC) WHERE status = 'review';
CREATE INDEX IF NOT EXISTS idx_bot_items_waiting
  ON bot_items(owner_bot_id, wait_until, wait_checked_at) WHERE status = 'waiting';
CREATE INDEX IF NOT EXISTS idx_bot_items_parent
  ON bot_items(parent_uid) WHERE parent_uid IS NOT NULL;

CREATE TABLE IF NOT EXISTS bot_item_dependencies (
  item_uid TEXT NOT NULL REFERENCES bot_items(uid) ON DELETE CASCADE,
  prerequisite_uid TEXT NOT NULL REFERENCES bot_items(uid) ON DELETE RESTRICT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (item_uid, prerequisite_uid),
  CHECK (item_uid != prerequisite_uid)
);
CREATE INDEX IF NOT EXISTS idx_bot_item_dependencies_prereq
  ON bot_item_dependencies(prerequisite_uid, item_uid);

CREATE TABLE IF NOT EXISTS bot_item_reviews (
  review_uid TEXT PRIMARY KEY,
  item_uid TEXT NOT NULL REFERENCES bot_items(uid) ON DELETE CASCADE,
  phase TEXT NOT NULL CHECK(phase IN ('pending', 'verifying', 'approved', 'publishing', 'settled', 'rejected', 'superseded')),
  spec_digest TEXT,
  candidate_digest TEXT,
  profile_id TEXT,
  profile_digest TEXT,
  target_key TEXT,
  expected_oid TEXT,
  candidate_oid TEXT,
  run_generation INTEGER NOT NULL DEFAULT 1,
  approver_principal TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_bot_item_reviews_active_item
  ON bot_item_reviews(item_uid)
  WHERE phase IN ('pending', 'verifying', 'approved', 'publishing');
CREATE UNIQUE INDEX IF NOT EXISTS idx_bot_item_reviews_publishing_target
  ON bot_item_reviews(target_key)
  WHERE phase = 'publishing' AND target_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bot_item_reviews_item_updated
  ON bot_item_reviews(item_uid, updated_at DESC);

CREATE TABLE IF NOT EXISTS bot_item_command_receipts (
  principal_key TEXT NOT NULL,
  request_id TEXT NOT NULL,
  args_digest TEXT NOT NULL,
  result_json TEXT NOT NULL,
  committed_at INTEGER NOT NULL,
  PRIMARY KEY (principal_key, request_id)
);

CREATE TABLE IF NOT EXISTS bot_journal_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bot_id TEXT NOT NULL,
  item_uid TEXT NOT NULL,
  terminal_version INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  projected_at INTEGER,
  UNIQUE (bot_id, item_uid, terminal_version)
);
CREATE INDEX IF NOT EXISTS idx_bot_journal_outbox_pending
  ON bot_journal_outbox(bot_id, id) WHERE projected_at IS NULL;

CREATE TABLE IF NOT EXISTS bot_item_links (
  item_uid TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('dispatch', 'pr', 'url', 'file')),
  ref TEXT NOT NULL,
  added_event INTEGER NOT NULL,
  PRIMARY KEY (item_uid, kind, ref)
);
CREATE INDEX IF NOT EXISTS idx_bot_item_links_ref ON bot_item_links(kind, ref);

ALTER TABLE crew_adoptions ADD COLUMN membership_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE bot_item_links ADD COLUMN meta TEXT;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_parent_insert
BEFORE INSERT ON bot_items
WHEN NEW.parent_uid IS NOT NULL
BEGIN
  SELECT CASE
    WHEN NEW.node_kind != 'task' THEN RAISE(ABORT, 'only_task_may_have_parent')
    WHEN NEW.parent_uid = NEW.uid THEN RAISE(ABORT, 'item_cannot_parent_itself')
    WHEN NOT EXISTS (
      SELECT 1 FROM bot_items p
      WHERE p.uid = NEW.parent_uid AND p.node_kind = 'group' AND p.parent_uid IS NULL
    ) THEN RAISE(ABORT, 'parent_must_be_root_group')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_parent_update
BEFORE UPDATE OF node_kind, parent_uid ON bot_items
BEGIN
  SELECT CASE
    WHEN NEW.parent_uid IS NOT NULL AND NEW.node_kind != 'task'
      THEN RAISE(ABORT, 'only_task_may_have_parent')
    WHEN NEW.parent_uid IS NOT NULL AND NEW.parent_uid = NEW.uid
      THEN RAISE(ABORT, 'item_cannot_parent_itself')
    WHEN NEW.parent_uid IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM bot_items p
      WHERE p.uid = NEW.parent_uid AND p.node_kind = 'group' AND p.parent_uid IS NULL
    ) THEN RAISE(ABORT, 'parent_must_be_root_group')
    WHEN OLD.node_kind = 'group' AND NEW.node_kind != 'group' AND EXISTS (
      SELECT 1 FROM bot_items c WHERE c.parent_uid = OLD.uid
    ) THEN RAISE(ABORT, 'group_with_children_cannot_become_task')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_no_insert_done
BEFORE INSERT ON bot_items
WHEN NEW.status = 'done' OR NEW.legacy_done != 0
BEGIN
  SELECT RAISE(ABORT, 'cannot_insert_done_or_legacy_done');
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_no_set_legacy_done
BEFORE UPDATE OF legacy_done ON bot_items
WHEN OLD.legacy_done = 0 AND NEW.legacy_done != 0
BEGIN
  SELECT RAISE(ABORT, 'cannot_mark_legacy_done_after_migration');
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_terminal_immutable
BEFORE UPDATE OF status ON bot_items
WHEN OLD.status IN ('done', 'canceled') AND NEW.status != OLD.status
BEGIN
  SELECT RAISE(ABORT, 'terminal_status_immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_done_requires_settled_review
BEFORE UPDATE OF status, accepted_review_uid ON bot_items
WHEN NEW.status = 'done' AND NEW.node_kind = 'task' AND NEW.legacy_done = 0
BEGIN
  SELECT CASE
    WHEN NEW.accepted_review_uid IS NULL THEN RAISE(ABORT, 'leaf_done_requires_settled_review')
    WHEN NOT EXISTS (
      SELECT 1 FROM bot_item_reviews r
      WHERE r.review_uid = NEW.accepted_review_uid
        AND r.item_uid = NEW.uid
        AND r.phase = 'settled'
        AND r.approver_principal IS NOT NULL
        AND (
          r.approver_principal = 'owner'
          OR r.approver_principal LIKE 'owner:%'
          OR r.approver_principal = 'host'
          OR r.approver_principal LIKE 'host:%'
        )
    ) THEN RAISE(ABORT, 'leaf_done_requires_settled_review')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_items_group_done_children
BEFORE UPDATE OF status ON bot_items
WHEN NEW.status = 'done' AND NEW.node_kind = 'group'
BEGIN
  SELECT CASE
    WHEN EXISTS (
      SELECT 1 FROM bot_items c
      WHERE c.parent_uid = NEW.uid AND c.status NOT IN ('done', 'canceled')
    ) THEN RAISE(ABORT, 'group_has_open_children')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_item_reviews_approver_insert
BEFORE INSERT ON bot_item_reviews
WHEN NEW.phase IN ('approved', 'publishing', 'settled')
BEGIN
  SELECT CASE
    WHEN NEW.approver_principal IS NULL OR NOT (
      NEW.approver_principal = 'owner'
      OR NEW.approver_principal LIKE 'owner:%'
      OR NEW.approver_principal = 'host'
      OR NEW.approver_principal LIKE 'host:%'
    ) THEN RAISE(ABORT, 'review_approval_requires_host_or_owner_principal')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_item_reviews_approver_update
BEFORE UPDATE OF phase, approver_principal ON bot_item_reviews
WHEN NEW.phase IN ('approved', 'publishing', 'settled')
BEGIN
  SELECT CASE
    WHEN NEW.approver_principal IS NULL OR NOT (
      NEW.approver_principal = 'owner'
      OR NEW.approver_principal LIKE 'owner:%'
      OR NEW.approver_principal = 'host'
      OR NEW.approver_principal LIKE 'host:%'
    ) THEN RAISE(ABORT, 'review_approval_requires_host_or_owner_principal')
  END;
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_item_reviews_settled_immutable
BEFORE UPDATE OF phase ON bot_item_reviews
WHEN OLD.phase = 'settled' AND NEW.phase != 'settled'
BEGIN
  SELECT RAISE(ABORT, 'settled_review_immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_bot_item_dependencies_leaf_only
BEFORE INSERT ON bot_item_dependencies
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM bot_items i WHERE i.uid = NEW.item_uid AND i.node_kind = 'task'
    ) THEN RAISE(ABORT, 'dependency_item_must_be_task')
    WHEN NOT EXISTS (
      SELECT 1 FROM bot_items p WHERE p.uid = NEW.prerequisite_uid AND p.node_kind = 'task'
    ) THEN RAISE(ABORT, 'dependency_prerequisite_must_be_task')
    WHEN EXISTS (
      SELECT 1 FROM bot_items p WHERE p.uid = NEW.prerequisite_uid AND p.legacy_done = 1
    ) THEN RAISE(ABORT, 'legacy_done_cannot_be_dependency_credential')
  END;
END;
`;
