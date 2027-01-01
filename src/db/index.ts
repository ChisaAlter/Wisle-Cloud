import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import Database from 'better-sqlite3';
import { drizzle as drizzleSqlite, type BetterSQLite3Database } from 'drizzle-orm/better-sqlite3';
import { drizzle as drizzlePg, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import type { DbDialect, WisleCloudConfig } from '../config.js';
import {
  runPgMigrations,
  type PgMigration,
  type PgMigrationResult,
  type PgPoolLike,
} from './pg-migrations.js';
import * as pgSchema from './pg-schema.js';
import * as schema from './schema.js';

export type SqliteDb = BetterSQLite3Database<typeof schema>;
export type PgDb = NodePgDatabase<typeof pgSchema>;

export interface DatabaseHandle {
  dialect: 'sqlite';
  db: SqliteDb;
  rawSqlite: Database.Database;
  ping(): Promise<void>;
  migrate(): Promise<void>;
  close(): Promise<void>;
}

export interface PostgresDatabaseHandle {
  dialect: 'postgresql';
  db: PgDb;
  pool: PgPoolLike;
  ping(): Promise<void>;
  migrate(extraMigrations?: readonly PgMigration[]): Promise<PgMigrationResult>;
  close(): Promise<void>;
}

export type AnyDatabaseHandle = DatabaseHandle | PostgresDatabaseHandle;

export interface DatabaseHealthStatus {
  ok: boolean;
  dialect: DbDialect;
  latencyMs: number;
  error?: string;
}

export type { PgMigration, PgMigrationResult, PgPoolClientLike, PgPoolLike, PgQueryResult } from './pg-migrations.js';
export {
  computeMigrationChecksum,
  PG_CORE_DDL_STATEMENTS,
  PG_CORE_MIGRATIONS,
  runPgMigrations,
} from './pg-migrations.js';

const SQLITE_BOOTSTRAP_SQL = `
CREATE TABLE IF NOT EXISTS model_sharing (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL,
  PRIMARY KEY(user_id, space_id)
);
CREATE TABLE IF NOT EXISTS space_models (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  version INTEGER NOT NULL,
  metadata TEXT,
  credential TEXT,
  PRIMARY KEY(user_id, space_id, id),
  UNIQUE(user_id, space_id, version)
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY NOT NULL,
  username TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  avatar_url TEXT,
  password_hash TEXT,
  auth_provider TEXT NOT NULL,
  external_subject TEXT,
  tenant_id TEXT,
  auth_epoch INTEGER NOT NULL DEFAULT 1,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_uq ON users(username);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_uq ON users(email);
CREATE UNIQUE INDEX IF NOT EXISTS users_provider_subject_uq ON users(auth_provider, external_subject);

CREATE TABLE IF NOT EXISTS spaces (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id TEXT,
  max_members INTEGER NOT NULL DEFAULT 10,
  block_server_fallback INTEGER NOT NULL DEFAULT 0,
  sandbox_machine_size TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS space_members (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS space_members_space_user_uq ON space_members(space_id, user_id);

CREATE TABLE IF NOT EXISTS auth_pkce_codes (
  code TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL,
  scope TEXT NOT NULL,
  state TEXT NOT NULL,
  auth_method TEXT NOT NULL DEFAULT 'password',
  auth_provider_id TEXT,
  auth_external_subject TEXT,
  auth_verified_email TEXT,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  family_id TEXT NOT NULL,
  refresh_token_hash TEXT NOT NULL,
  auth_method TEXT NOT NULL DEFAULT 'password',
  auth_provider_id TEXT,
  auth_external_subject TEXT,
  auth_verified_email TEXT,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS auth_sessions_refresh_hash_uq ON auth_sessions(refresh_token_hash);

CREATE TABLE IF NOT EXISTS auth_refresh_rotations (
  old_session_id TEXT PRIMARY KEY NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  family_id TEXT NOT NULL,
  idempotency_key_hash TEXT NOT NULL,
  new_session_id TEXT NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  encrypted_result_json TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_refresh_rotations_expires_idx ON auth_refresh_rotations(expires_at_ms);
CREATE INDEX IF NOT EXISTS auth_refresh_rotations_family_idx ON auth_refresh_rotations(family_id);

CREATE TABLE IF NOT EXISTS credentials (
  id TEXT PRIMARY KEY NOT NULL,
  scope TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT REFERENCES spaces(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  model_pattern TEXT NOT NULL DEFAULT '*',
  auth_kind TEXT NOT NULL,
  label TEXT NOT NULL,
  masked_preview TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  auth_tag TEXT NOT NULL,
  env_keys_json TEXT NOT NULL DEFAULT '[]',
  dek_wrapped TEXT,
  dek_iv TEXT,
  dek_auth_tag TEXT,
  key_version INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  expires_at_ms INTEGER,
  refresh_version INTEGER NOT NULL DEFAULT 1,
  refresh_lease_owner TEXT,
  refresh_lease_until_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  machine_id TEXT,
  cloud_share_enabled INTEGER NOT NULL DEFAULT 0,
  share_capabilities_json TEXT NOT NULL DEFAULT '["conversations","workspaces","bots","streams"]',
  hostname TEXT,
  alias TEXT,
  platform TEXT NOT NULL,
  arch TEXT NOT NULL,
  client_version TEXT NOT NULL,
  protocol_version TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  ed25519_public_key TEXT,
  key_fingerprint TEXT,
  capabilities_json TEXT NOT NULL,
  trust_mode TEXT NOT NULL DEFAULT 'enforce',
  seal_intact INTEGER NOT NULL DEFAULT 1,
  last_seen_at_ms INTEGER,
  revoked_at_ms INTEGER,
  tombstone_reason TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS space_runtimes (
  space_id TEXT PRIMARY KEY NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  execution_mode TEXT NOT NULL,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  target_device_id TEXT,
  config_json TEXT NOT NULL,
  last_active_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS handoff_snapshots (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  logical_repo_key TEXT NOT NULL,
  branch TEXT NOT NULL,
  base_commit_sha TEXT NOT NULL,
  bundle_sha256 TEXT NOT NULL,
  patch_payload TEXT NOT NULL,
  untracked_files_json TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'staged',
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS space_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  workspace_id TEXT,
  logical_repo_key TEXT,
  branch TEXT,
  archived INTEGER NOT NULL DEFAULT 0,
  running INTEGER NOT NULL DEFAULT 0,
  owner_tag TEXT,
  bot_id TEXT,
  logical_chat_id TEXT,
  generation INTEGER NOT NULL DEFAULT 1,
  visibility_state TEXT NOT NULL DEFAULT 'active',
  active_host_kind TEXT,
  active_host_id TEXT,
  target_instance_id TEXT,
  lease_epoch INTEGER NOT NULL DEFAULT 1,
  current_root_digest TEXT,
  target_cwd TEXT,
  is_scratch INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS space_session_events (
  id TEXT PRIMARY KEY NOT NULL,
  session_id TEXT NOT NULL REFERENCES space_sessions(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  type TEXT NOT NULL,
  data_json TEXT NOT NULL,
  surface_op_json TEXT,
  source_event_seqs_json TEXT,
  ignorable INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS session_events_session_seq_uq ON space_session_events(session_id, seq);

CREATE TABLE IF NOT EXISTS confirmation_requests (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES space_sessions(id) ON DELETE CASCADE,
  bot_id TEXT,
  kind TEXT NOT NULL,
  permission_tier TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  call_id TEXT,
  target_device_id TEXT,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  reason TEXT NOT NULL,
  target_summary_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  decided_by_user_id TEXT,
  decided_via TEXT,
  decided_at_ms INTEGER,
  action_digest TEXT,
  lease_epoch INTEGER,
  consumed_at_ms INTEGER,
  consumed_by_host TEXT,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS standing_grants (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  issued_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  device_id TEXT,
  logical_repo_key TEXT,
  allowed_tier TEXT NOT NULL,
  tool_allowlist_json TEXT NOT NULL,
  path_prefixes_json TEXT NOT NULL,
  command_prefixes_json TEXT NOT NULL,
  local_attestation TEXT,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS handoff_packs (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  storage_path TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_oauth_states (
  state TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT REFERENCES spaces(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  provider TEXT NOT NULL,
  server_url TEXT NOT NULL,
  label TEXT NOT NULL,
  authorization_endpoint TEXT NOT NULL,
  token_endpoint TEXT NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  credential_id TEXT,
  return_url TEXT,
  secret_ciphertext TEXT NOT NULL,
  secret_iv TEXT NOT NULL,
  secret_auth_tag TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS external_identities (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL,
  external_subject TEXT NOT NULL,
  email TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS external_identities_provider_subject_uq ON external_identities(provider_id, external_subject);

CREATE TABLE IF NOT EXISTS external_oauth_states (
  state TEXT PRIMARY KEY NOT NULL,
  provider_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  desktop_client_id TEXT,
  desktop_redirect_uri TEXT,
  desktop_code_challenge TEXT,
  desktop_code_challenge_method TEXT,
  desktop_state TEXT,
  desktop_scope TEXT,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS billing_accounts (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  currency TEXT NOT NULL DEFAULT 'USD',
  balance_cents INTEGER NOT NULL DEFAULT 0,
  quota_limit_cents INTEGER,
  used_this_period_cents INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  period_start_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS billing_accounts_owner_uq ON billing_accounts(owner_user_id);

CREATE TABLE IF NOT EXISTS billing_ledger (
  id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL REFERENCES billing_accounts(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_type TEXT NOT NULL DEFAULT 'user',
  space_id TEXT REFERENCES spaces(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  balance_after_cents INTEGER NOT NULL,
  currency TEXT NOT NULL DEFAULT 'USD',
  idempotency_key TEXT,
  description TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS billing_ledger_account_idem_uq ON billing_ledger(account_id, idempotency_key);

CREATE TABLE IF NOT EXISTS usage_records (
  id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL REFERENCES billing_accounts(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_type TEXT NOT NULL DEFAULT 'user',
  space_id TEXT REFERENCES spaces(id) ON DELETE SET NULL,
  session_id TEXT,
  ledger_id TEXT REFERENCES billing_ledger(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  provider TEXT,
  model TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  sandbox_seconds INTEGER NOT NULL DEFAULT 0,
  cost_cents INTEGER NOT NULL,
  slice_ended_at_ms INTEGER,
  idempotency_key TEXT,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS usage_records_account_idem_uq ON usage_records(account_id, idempotency_key);

CREATE TABLE IF NOT EXISTS session_bundles (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  bundle_version TEXT NOT NULL DEFAULT '1.0',
  bundle_sha256 TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  events_gzip_base64 TEXT NOT NULL,
  attachments_json TEXT NOT NULL DEFAULT '[]',
  byte_size INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL DEFAULT 'free',
  status TEXT NOT NULL DEFAULT 'active',
  billing_cycle TEXT NOT NULL DEFAULT 'none',
  source TEXT NOT NULL DEFAULT 'default',
  included_compute_minutes INTEGER NOT NULL DEFAULT 0,
  used_compute_minutes INTEGER NOT NULL DEFAULT 0,
  overage_minutes_in_period INTEGER NOT NULL DEFAULT 0,
  overage_billed_cents_in_period INTEGER NOT NULL DEFAULT 0,
  current_period_start_ms INTEGER NOT NULL,
  current_period_end_ms INTEGER,
  external_order_id TEXT,
  note TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_owner_uq ON subscriptions(owner_user_id);

CREATE TABLE IF NOT EXISTS redemption_codes (
  id TEXT PRIMARY KEY NOT NULL,
  code_hash TEXT NOT NULL,
  code_hint TEXT NOT NULL DEFAULT '',
  plan_id TEXT NOT NULL,
  duration_days INTEGER NOT NULL DEFAULT 30,
  max_redemptions INTEGER NOT NULL DEFAULT 1,
  redeemed_count INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  expires_at_ms INTEGER,
  note TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS redemption_codes_hash_uq ON redemption_codes(code_hash);

CREATE TABLE IF NOT EXISTS subscription_redemptions (
  id TEXT PRIMARY KEY NOT NULL,
  code_id TEXT NOT NULL REFERENCES redemption_codes(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL,
  duration_days INTEGER NOT NULL,
  granted_minutes INTEGER NOT NULL,
  action TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS subscription_redemptions_code_user_uq ON subscription_redemptions(code_id, user_id);

CREATE TABLE IF NOT EXISTS space_attachment_blobs (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  byte_size INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, sha256)
);
CREATE INDEX IF NOT EXISTS space_attachment_blobs_owner_idx ON space_attachment_blobs(execution_owner_id);

CREATE TABLE IF NOT EXISTS pending_sandbox_settlements (
  idempotency_key TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  runner_id TEXT NOT NULL,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  machine_size TEXT NOT NULL,
  started_at_ms INTEGER NOT NULL,
  ended_at_ms INTEGER NOT NULL,
  duration_seconds INTEGER NOT NULL,
  reason TEXT NOT NULL,
  billing_run_id TEXT NOT NULL,
  slice_seq INTEGER NOT NULL,
  entitlement_period_start_ms INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_sandbox_settlements_created_idx ON pending_sandbox_settlements(created_at_ms);

CREATE TABLE IF NOT EXISTS subscription_periods (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL,
  included_compute_minutes INTEGER NOT NULL,
  used_compute_minutes INTEGER NOT NULL,
  overage_minutes INTEGER NOT NULL DEFAULT 0,
  overage_billed_cents INTEGER NOT NULL DEFAULT 0,
  period_start_ms INTEGER NOT NULL,
  period_end_ms INTEGER NOT NULL,
  archived_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS subscription_periods_owner_start_idx ON subscription_periods(owner_user_id, period_start_ms);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  actor_type TEXT NOT NULL,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  actor_label TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT,
  summary TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  request_id TEXT,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_audit_logs_created_idx ON admin_audit_logs(created_at_ms);
CREATE INDEX IF NOT EXISTS admin_audit_logs_action_idx ON admin_audit_logs(action, created_at_ms);
CREATE INDEX IF NOT EXISTS admin_audit_logs_target_idx ON admin_audit_logs(target_type, target_id);
CREATE TRIGGER IF NOT EXISTS admin_audit_logs_no_update
BEFORE UPDATE ON admin_audit_logs
WHEN NOT (
  OLD.actor_user_id IS NOT NULL
  AND NEW.actor_user_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id)
  AND NEW.id = OLD.id
  AND NEW.actor_type = OLD.actor_type
  AND NEW.actor_label = OLD.actor_label
  AND NEW.action = OLD.action
  AND NEW.target_type = OLD.target_type
  AND NEW.target_id IS OLD.target_id
  AND NEW.summary = OLD.summary
  AND NEW.payload_json = OLD.payload_json
  AND NEW.request_id IS OLD.request_id
  AND NEW.created_at_ms = OLD.created_at_ms
)
BEGIN
  SELECT RAISE(ABORT, 'admin_audit_logs is append-only');
END;
CREATE TRIGGER IF NOT EXISTS admin_audit_logs_no_delete
BEFORE DELETE ON admin_audit_logs
BEGIN
  SELECT RAISE(ABORT, 'admin_audit_logs is append-only');
END;
CREATE TRIGGER IF NOT EXISTS admin_audit_logs_no_replace
BEFORE INSERT ON admin_audit_logs
WHEN EXISTS (SELECT 1 FROM admin_audit_logs WHERE id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'admin_audit_logs is append-only');
END;

CREATE TABLE IF NOT EXISTS admin_external_operations (
  id TEXT PRIMARY KEY NOT NULL,
  operation_type TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  actor_label TEXT NOT NULL,
  request_id TEXT,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  result_json TEXT,
  error_code TEXT,
  error_message TEXT,
  audit_finalized_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_external_operations_pending_idx ON admin_external_operations(audit_finalized_at_ms, created_at_ms);
CREATE INDEX IF NOT EXISTS admin_external_operations_target_idx ON admin_external_operations(operation_type, target_id);

CREATE TABLE IF NOT EXISTS site_config_revisions (
  id TEXT PRIMARY KEY NOT NULL,
  config_key TEXT NOT NULL DEFAULT 'official_site',
  version INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by_label TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS site_config_revisions_key_ver_uq ON site_config_revisions(config_key, version);

CREATE TABLE IF NOT EXISTS user_linked_servers (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  server_origin TEXT NOT NULL,
  server_id TEXT,
  oidc_provider_id TEXT NOT NULL DEFAULT 'wisle',
  oidc_client_id TEXT NOT NULL UNIQUE,
  oidc_client_secret_hash TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  allow_any_wisle_user INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  last_used_at_ms INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS user_linked_servers_owner_origin_uq ON user_linked_servers(owner_user_id, server_origin);
CREATE UNIQUE INDEX IF NOT EXISTS user_linked_servers_client_id_uq ON user_linked_servers(oidc_client_id);
CREATE INDEX IF NOT EXISTS user_linked_servers_owner_idx ON user_linked_servers(owner_user_id);

CREATE TABLE IF NOT EXISTS oidc_idp_codes (
  code_hash TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL REFERENCES user_linked_servers(oidc_client_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  nonce TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  auth_method TEXT NOT NULL DEFAULT 'password',
  auth_provider_id TEXT,
  auth_external_subject TEXT,
  auth_verified_email TEXT,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS oidc_idp_codes_expires_idx ON oidc_idp_codes(expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_idp_keys (
  kid TEXT PRIMARY KEY NOT NULL,
  alg TEXT NOT NULL DEFAULT 'RS256',
  public_jwk_json TEXT NOT NULL,
  private_jwk_enc_json TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS oidc_idp_keys_active_created_idx ON oidc_idp_keys(active, created_at_ms);

CREATE TABLE IF NOT EXISTS oidc_idp_external_states (
  external_state TEXT PRIMARY KEY NOT NULL REFERENCES external_oauth_states(state) ON DELETE CASCADE,
  oidc_client_id TEXT NOT NULL,
  oidc_redirect_uri TEXT NOT NULL,
  oidc_scope TEXT NOT NULL,
  oidc_state TEXT NOT NULL,
  oidc_nonce TEXT NOT NULL,
  oidc_code_challenge TEXT NOT NULL,
  oidc_code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_switches (
  operation_id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resource_kind TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  source_host_json TEXT NOT NULL,
  source_epoch INTEGER NOT NULL,
  target_host_json TEXT NOT NULL,
  target_instance_id TEXT,
  preallocated_target_ids_json TEXT NOT NULL,
  root_digest TEXT,
  watermarks_json TEXT,
  state TEXT NOT NULL,
  verified_receipt_json TEXT,
  activation_status TEXT,
  bot_state_status TEXT,
  activated_at_ms INTEGER,
  server_epoch INTEGER,
  error_code TEXT,
  error_message TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS execution_switches_space_resource_idx ON execution_switches(space_id, resource_kind, resource_id);
CREATE INDEX IF NOT EXISTS execution_switches_space_state_idx ON execution_switches(space_id, state, updated_at_ms);

CREATE TABLE IF NOT EXISTS session_transfer_fences (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL,
  operation_id TEXT NOT NULL UNIQUE REFERENCES execution_switches(operation_id) ON DELETE CASCADE,
  PRIMARY KEY (space_id, session_id)
);

CREATE TABLE IF NOT EXISTS bot_placements (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  folder TEXT NOT NULL,
  name TEXT NOT NULL,
  active_host_kind TEXT NOT NULL DEFAULT 'local',
  active_host_id TEXT,
  target_instance_id TEXT,
  lease_epoch INTEGER NOT NULL DEFAULT 1,
  lease_expires_at_ms INTEGER,
  current_root_digest TEXT,
  home_logical_chat_id TEXT,
  active_raw_session_id TEXT,
  host_state TEXT NOT NULL DEFAULT 'active',
  auto_failover_enabled INTEGER NOT NULL DEFAULT 0,
  snapshot_revision INTEGER NOT NULL DEFAULT 1,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, bot_id)
);
CREATE INDEX IF NOT EXISTS bot_placements_space_host_idx ON bot_placements(space_id, active_host_kind);

CREATE TABLE IF NOT EXISTS bot_cron_slot_claims (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  automation_id TEXT NOT NULL,
  slot_at TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  host_id TEXT,
  claimed_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, bot_id, automation_id, slot_at)
);
CREATE INDEX IF NOT EXISTS bot_cron_slot_claims_space_bot_idx ON bot_cron_slot_claims(space_id, bot_id, claimed_at_ms);

CREATE TABLE IF NOT EXISTS bot_wake_schedules (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  automation_id TEXT NOT NULL,
  next_run_at_ms INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  definition_version INTEGER NOT NULL DEFAULT 1,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, bot_id, automation_id)
);
CREATE INDEX IF NOT EXISTS bot_wake_schedules_due_idx ON bot_wake_schedules(space_id, enabled, next_run_at_ms);

CREATE TABLE IF NOT EXISTS bot_worker_receipts (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  dispatch_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  result_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, dispatch_id)
);
CREATE INDEX IF NOT EXISTS bot_worker_receipts_space_bot_idx ON bot_worker_receipts(space_id, bot_id, created_at_ms);

CREATE TABLE IF NOT EXISTS bot_group_deliveries (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL,
  delivery_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  sender_bot_id TEXT NOT NULL,
  target_bot_id TEXT NOT NULL,
  target_epoch INTEGER NOT NULL,
  payload_digest TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'delivered',
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, group_id, delivery_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS bot_group_deliveries_group_seq_uq ON bot_group_deliveries(space_id, group_id, seq);

CREATE TABLE IF NOT EXISTS bot_checkpoints (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  root_digest TEXT NOT NULL,
  watermarks_json TEXT NOT NULL DEFAULT '{}',
  replicated_to_cloud INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS bot_checkpoints_space_bot_created_idx ON bot_checkpoints(space_id, bot_id, created_at_ms);

CREATE TABLE IF NOT EXISTS im_inbox_events (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  account_id TEXT NOT NULL,
  conversation_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  delivered_epoch INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'delivered',
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS im_inbox_events_scope_uq ON im_inbox_events(space_id, channel, account_id, conversation_id, event_id);
CREATE INDEX IF NOT EXISTS im_inbox_events_space_bot_idx ON im_inbox_events(space_id, bot_id, created_at_ms);

CREATE TABLE IF NOT EXISTS im_outbound_receipts (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  channel TEXT NOT NULL,
  business_key TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  provider_receipt_id TEXT,
  error_message TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS im_outbound_receipts_biz_uq ON im_outbound_receipts(space_id, bot_id, channel, business_key);
CREATE INDEX IF NOT EXISTS im_outbound_receipts_status_idx ON im_outbound_receipts(space_id, status, updated_at_ms);

CREATE TABLE IF NOT EXISTS bot_reconcile_conflicts (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  base_root_digest TEXT,
  data_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  payload_json TEXT NOT NULL,
  resolution_json TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS bot_reconcile_conflicts_space_bot_idx ON bot_reconcile_conflicts(space_id, bot_id, status, created_at_ms);

CREATE TABLE IF NOT EXISTS account_remote_invitations (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  target_identifier TEXT,
  code_hash TEXT NOT NULL,
  code_hint TEXT NOT NULL,
  note TEXT,
  grant_expires_in_days INTEGER,
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at_ms INTEGER NOT NULL,
  accepted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  accepted_at_ms INTEGER,
  revoked_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS account_remote_invitations_code_hash_uq ON account_remote_invitations(code_hash);
CREATE INDEX IF NOT EXISTS account_remote_invitations_owner_idx ON account_remote_invitations(owner_user_id, status, created_at_ms);

CREATE TABLE IF NOT EXISTS account_remote_grants (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grantee_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  invitation_id TEXT REFERENCES account_remote_invitations(id) ON DELETE SET NULL,
  note TEXT,
  expires_at_ms INTEGER,
  revoked_at_ms INTEGER,
  revoked_reason TEXT,
  last_used_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS account_remote_grants_owner_idx ON account_remote_grants(owner_user_id, revoked_at_ms, created_at_ms);
CREATE INDEX IF NOT EXISTS account_remote_grants_grantee_idx ON account_remote_grants(grantee_user_id, revoked_at_ms, created_at_ms);
CREATE INDEX IF NOT EXISTS account_remote_grants_device_idx ON account_remote_grants(device_id, revoked_at_ms);

CREATE TABLE IF NOT EXISTS account_profile_domains (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  domain TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  etag TEXT NOT NULL,
  schema_version INTEGER NOT NULL DEFAULT 1,
  payload_json TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, domain)
);
CREATE INDEX IF NOT EXISTS account_profile_domains_owner_domain_idx ON account_profile_domains(owner_user_id, domain);

CREATE TABLE IF NOT EXISTS space_drive_artifacts (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  artifact_path TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  etag TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  storage_path TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, artifact_path)
);
CREATE INDEX IF NOT EXISTS space_drive_artifacts_owner_space_idx ON space_drive_artifacts(owner_user_id, space_id);

CREATE TABLE IF NOT EXISTS account_e2ee_vaults (
  space_id TEXT PRIMARY KEY NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  etag TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS account_e2ee_vaults_owner_uq ON account_e2ee_vaults(owner_user_id);

CREATE TABLE IF NOT EXISTS credential_unseal_audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT,
  credential_id TEXT NOT NULL,
  space_id TEXT,
  outcome TEXT NOT NULL,
  error_code TEXT,
  ip TEXT,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credential_unseal_audit_logs_actor_created_idx ON credential_unseal_audit_logs(actor_user_id, created_at_ms);
CREATE INDEX IF NOT EXISTS credential_unseal_audit_logs_cred_created_idx ON credential_unseal_audit_logs(credential_id, created_at_ms);

CREATE TABLE IF NOT EXISTS device_cloud_share_audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  machine_id TEXT,
  enabled INTEGER NOT NULL,
  share_capabilities_json TEXT NOT NULL DEFAULT '[]',
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS device_cloud_share_audit_logs_actor_created_idx ON device_cloud_share_audit_logs(actor_user_id, created_at_ms);

CREATE TABLE IF NOT EXISTS workspace_locations (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  workspace_key TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL,
  generation INTEGER NOT NULL DEFAULT 1,
  auth_epoch INTEGER NOT NULL DEFAULT 1,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, workspace_key)
);
CREATE INDEX IF NOT EXISTS workspace_locations_owner_space_idx ON workspace_locations(owner_user_id, space_id);

CREATE TABLE IF NOT EXISTS workspace_location_cas_ops (
  idempotency_key TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  workspace_key TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS space_invitations (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  inviter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS space_invitations_code_hash_uq ON space_invitations(code_hash);
CREATE INDEX IF NOT EXISTS space_invitations_space_created_idx ON space_invitations(space_id, created_at_ms);

CREATE TABLE IF NOT EXISTS space_session_catalog (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL,
  title TEXT NOT NULL,
  workspace_id TEXT,
  cwd TEXT,
  blank INTEGER NOT NULL,
  is_scratch INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, session_id)
);

CREATE TABLE IF NOT EXISTS space_sidebar_state (
  space_id TEXT PRIMARY KEY REFERENCES spaces(id) ON DELETE CASCADE,
  pinned_ids_json TEXT NOT NULL DEFAULT '[]',
  archived_ids_json TEXT NOT NULL DEFAULT '[]',
  scratch_cwd TEXT
);

CREATE TABLE IF NOT EXISTS space_workspaces (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL,
  title TEXT NOT NULL,
  path TEXT NOT NULL,
  git_remote_key TEXT,
  session_ids_json TEXT NOT NULL DEFAULT '[]',
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (space_id, workspace_id)
);
CREATE INDEX IF NOT EXISTS space_workspaces_space_updated_idx ON space_workspaces(space_id, updated_at_ms);

CREATE TABLE IF NOT EXISTS data_plane_token_jtis (
  jti TEXT PRIMARY KEY NOT NULL,
  tenant_id TEXT NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  audience TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  single_use INTEGER NOT NULL DEFAULT 0,
  operation_id TEXT,
  issued_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  revoked_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS data_plane_token_jtis_expires_idx ON data_plane_token_jtis(expires_at_ms);
CREATE INDEX IF NOT EXISTS data_plane_token_jtis_space_idx ON data_plane_token_jtis(space_id, tenant_id);

CREATE TABLE IF NOT EXISTS device_auth_challenges (
  challenge_id TEXT PRIMARY KEY NOT NULL,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  nonce TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS device_auth_challenges_device_idx ON device_auth_challenges(device_id, expires_at_ms);

CREATE TABLE IF NOT EXISTS credit_accounts (
  id TEXT PRIMARY KEY NOT NULL,
  tenant_id TEXT NOT NULL,
  account_kind TEXT NOT NULL,
  cycle_id TEXT,
  cycle_reset_at_ms INTEGER,
  balance_milli_credits INTEGER NOT NULL DEFAULT 0
    CHECK (account_kind NOT IN ('cycle_grant', 'prepaid_wallet', 'escrow_hold') OR balance_milli_credits >= 0),
  version INTEGER NOT NULL DEFAULT 1,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credit_accounts_tenant_kind_idx ON credit_accounts(tenant_id, account_kind);

CREATE TABLE IF NOT EXISTS credit_journal_entries (
  id TEXT PRIMARY KEY NOT NULL,
  tenant_id TEXT NOT NULL,
  space_id TEXT,
  entry_kind TEXT NOT NULL,
  hold_id TEXT,
  idempotency_key TEXT,
  description TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credit_journal_entries_tenant_created_idx ON credit_journal_entries(tenant_id, created_at_ms);
CREATE INDEX IF NOT EXISTS credit_journal_entries_hold_idx ON credit_journal_entries(hold_id);
CREATE TRIGGER IF NOT EXISTS credit_journal_entries_no_update
BEFORE UPDATE ON credit_journal_entries
BEGIN
  SELECT RAISE(ABORT, 'credit_journal_entries is append-only');
END;
CREATE TRIGGER IF NOT EXISTS credit_journal_entries_no_delete
BEFORE DELETE ON credit_journal_entries
BEGIN
  SELECT RAISE(ABORT, 'credit_journal_entries is append-only');
END;

CREATE TABLE IF NOT EXISTS credit_postings (
  id TEXT PRIMARY KEY NOT NULL,
  journal_entry_id TEXT NOT NULL REFERENCES credit_journal_entries(id) ON DELETE RESTRICT,
  account_id TEXT NOT NULL REFERENCES credit_accounts(id) ON DELETE RESTRICT,
  tenant_id TEXT NOT NULL,
  amount_signed INTEGER NOT NULL CHECK (amount_signed != 0),
  balance_after INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credit_postings_entry_idx ON credit_postings(journal_entry_id);
CREATE INDEX IF NOT EXISTS credit_postings_account_created_idx ON credit_postings(account_id, created_at_ms);
CREATE INDEX IF NOT EXISTS credit_postings_tenant_created_idx ON credit_postings(tenant_id, created_at_ms);
CREATE TRIGGER IF NOT EXISTS credit_postings_no_update
BEFORE UPDATE ON credit_postings
BEGIN
  SELECT RAISE(ABORT, 'credit_postings is append-only');
END;
CREATE TRIGGER IF NOT EXISTS credit_postings_no_delete
BEFORE DELETE ON credit_postings
BEGIN
  SELECT RAISE(ABORT, 'credit_postings is append-only');
END;

CREATE TABLE IF NOT EXISTS credit_holds (
  id TEXT PRIMARY KEY NOT NULL,
  tenant_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT,
  operation_id TEXT,
  cycle_id TEXT NOT NULL,
  cycle_reset_at_ms INTEGER NOT NULL,
  amount_milli_credits INTEGER NOT NULL CHECK (amount_milli_credits > 0),
  settled_milli_credits INTEGER NOT NULL DEFAULT 0,
  refunded_milli_credits INTEGER NOT NULL DEFAULT 0,
  overrun_milli_credits INTEGER NOT NULL DEFAULT 0,
  hold_sources_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'HELD',
  version INTEGER NOT NULL DEFAULT 1,
  refund_receipt_id TEXT,
  reason TEXT,
  expires_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  finalized_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS credit_holds_tenant_status_idx ON credit_holds(tenant_id, status, created_at_ms);
CREATE INDEX IF NOT EXISTS credit_holds_expiry_idx ON credit_holds(status, expires_at_ms);

CREATE TABLE IF NOT EXISTS credit_idempotency_keys (
  scope TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (scope, tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS credit_redemption_codes (
  id TEXT PRIMARY KEY NOT NULL,
  code_hash TEXT NOT NULL,
  code_hint TEXT NOT NULL,
  amount_milli_credits INTEGER NOT NULL CHECK (amount_milli_credits > 0),
  bucket_kind TEXT NOT NULL DEFAULT 'prepaid_wallet',
  plan_id TEXT,
  redeemed_by_tenant_id TEXT,
  redeemed_by_user_id TEXT,
  redeemed_at_ms INTEGER,
  expires_at_ms INTEGER,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS credit_redemption_codes_hash_uq ON credit_redemption_codes(code_hash);
`;

function ensureSqliteColumns(rawSqlite: Database.Database): void {
  const userColumns = rawSqlite.prepare('PRAGMA table_info(users)').all() as Array<{ name?: string }>;
  if (!userColumns.some((col) => col.name === 'avatar_url')) {
    rawSqlite.exec('ALTER TABLE users ADD COLUMN avatar_url TEXT');
  }
  if (!userColumns.some((col) => col.name === 'auth_epoch')) {
    rawSqlite.exec('ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 1');
  }
  if (!userColumns.some((col) => col.name === 'tenant_id')) {
    rawSqlite.exec('ALTER TABLE users ADD COLUMN tenant_id TEXT');
  }
  const deviceColumns = rawSqlite
    .prepare('PRAGMA table_info(devices)')
    .all() as Array<{ name?: string }>;
  if (deviceColumns.length > 0) {
    const missingDeviceCols: Array<[string, string]> = [
      ['machine_id', 'TEXT'],
      ['cloud_share_enabled', 'INTEGER NOT NULL DEFAULT 0'],
      [
        'share_capabilities_json',
        `TEXT NOT NULL DEFAULT '["conversations","workspaces","bots","streams"]'`,
      ],
      ['hostname', 'TEXT'],
      ['alias', 'TEXT'],
      ['ed25519_public_key', 'TEXT'],
      ['key_fingerprint', 'TEXT'],
    ];
    for (const [colName, colDef] of missingDeviceCols) {
      if (!deviceColumns.some((col) => col.name === colName)) {
        rawSqlite.exec(`ALTER TABLE devices ADD COLUMN ${colName} ${colDef}`);
      }
    }
    rawSqlite.exec(
      'CREATE INDEX IF NOT EXISTS devices_owner_machine_idx ON devices(owner_user_id, machine_id)',
    );
  }
  const credentialColumns = rawSqlite
    .prepare('PRAGMA table_info(credentials)')
    .all() as Array<{ name?: string }>;
  if (credentialColumns.length > 0) {
    const missingCredentialCols: Array<[string, string]> = [
      ['env_keys_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['dek_wrapped', 'TEXT'],
      ['dek_iv', 'TEXT'],
      ['dek_auth_tag', 'TEXT'],
      ['key_version', 'INTEGER NOT NULL DEFAULT 1'],
    ];
    for (const [colName, colDef] of missingCredentialCols) {
      if (!credentialColumns.some((col) => col.name === colName)) {
        rawSqlite.exec(`ALTER TABLE credentials ADD COLUMN ${colName} ${colDef}`);
      }
    }
  }
  const spaceColumns = rawSqlite.prepare('PRAGMA table_info(spaces)').all() as Array<{ name?: string }>;
  if (!spaceColumns.some((col) => col.name === 'sandbox_machine_size')) {
    rawSqlite.exec('ALTER TABLE spaces ADD COLUMN sandbox_machine_size TEXT');
  }
  if (!spaceColumns.some((col) => col.name === 'tenant_id')) {
    rawSqlite.exec('ALTER TABLE spaces ADD COLUMN tenant_id TEXT');
  }
  const subColumns = rawSqlite
    .prepare('PRAGMA table_info(subscriptions)')
    .all() as Array<{ name?: string }>;
  if (subColumns.length > 0) {
    if (!subColumns.some((col) => col.name === 'overage_minutes_in_period')) {
      rawSqlite.exec(
        'ALTER TABLE subscriptions ADD COLUMN overage_minutes_in_period INTEGER NOT NULL DEFAULT 0',
      );
    }
    if (!subColumns.some((col) => col.name === 'overage_billed_cents_in_period')) {
      rawSqlite.exec(
        'ALTER TABLE subscriptions ADD COLUMN overage_billed_cents_in_period INTEGER NOT NULL DEFAULT 0',
      );
    }
  }
  const ledgerColumns = rawSqlite
    .prepare('PRAGMA table_info(billing_ledger)')
    .all() as Array<{ name?: string }>;
  if (ledgerColumns.length > 0 && !ledgerColumns.some((col) => col.name === 'actor_type')) {
    rawSqlite.exec("ALTER TABLE billing_ledger ADD COLUMN actor_type TEXT NOT NULL DEFAULT 'user'");
  }
  const usageColumns = rawSqlite
    .prepare('PRAGMA table_info(usage_records)')
    .all() as Array<{ name?: string }>;
  if (usageColumns.length > 0) {
    if (!usageColumns.some((col) => col.name === 'actor_type')) {
      rawSqlite.exec("ALTER TABLE usage_records ADD COLUMN actor_type TEXT NOT NULL DEFAULT 'user'");
    }
    if (!usageColumns.some((col) => col.name === 'slice_ended_at_ms')) {
      rawSqlite.exec('ALTER TABLE usage_records ADD COLUMN slice_ended_at_ms INTEGER');
    }
  }
  for (const tableName of ['auth_sessions', 'auth_pkce_codes', 'oidc_idp_codes'] as const) {
    const cols = rawSqlite.prepare(`PRAGMA table_info(${tableName})`).all() as Array<{ name?: string }>;
    if (cols.length === 0) continue;
    if (!cols.some((col) => col.name === 'auth_method')) {
      rawSqlite.exec(`ALTER TABLE ${tableName} ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'`);
    }
    if (!cols.some((col) => col.name === 'auth_provider_id')) {
      rawSqlite.exec(`ALTER TABLE ${tableName} ADD COLUMN auth_provider_id TEXT`);
    }
    if (!cols.some((col) => col.name === 'auth_external_subject')) {
      rawSqlite.exec(`ALTER TABLE ${tableName} ADD COLUMN auth_external_subject TEXT`);
    }
    if (!cols.some((col) => col.name === 'auth_verified_email')) {
      rawSqlite.exec(`ALTER TABLE ${tableName} ADD COLUMN auth_verified_email TEXT`);
    }
  }
  const catalogColumns = rawSqlite.prepare('PRAGMA table_info(space_session_catalog)').all() as Array<{ name: string }>;
  if (catalogColumns.length && !catalogColumns.some(column => column.name === 'cwd')) {
    rawSqlite.exec('ALTER TABLE space_session_catalog ADD COLUMN cwd TEXT');
  }
  const workspaceColumns = rawSqlite.prepare('PRAGMA table_info(space_workspaces)').all() as Array<{ name: string }>;
  if (workspaceColumns.length && !workspaceColumns.some(column => column.name === 'session_ids_json')) {
    rawSqlite.exec("ALTER TABLE space_workspaces ADD COLUMN session_ids_json TEXT NOT NULL DEFAULT '[]'");
  }
  const eventColumns = rawSqlite.prepare('PRAGMA table_info(space_session_events)').all() as Array<{ name: string }>;
  if (eventColumns.length && !eventColumns.some(column => column.name === 'source_event_seqs_json')) {
    rawSqlite.exec('ALTER TABLE space_session_events ADD COLUMN source_event_seqs_json TEXT');
  }
  const sessionColumns = rawSqlite
    .prepare('PRAGMA table_info(space_sessions)')
    .all() as Array<{ name?: string }>;
  if (sessionColumns.length > 0) {
    const missingSessionCols: Array<[string, string]> = [
      ['owner_tag', 'TEXT'],
      ['bot_id', 'TEXT'],
      ['logical_chat_id', 'TEXT'],
      ['generation', 'INTEGER NOT NULL DEFAULT 1'],
      ['visibility_state', "TEXT NOT NULL DEFAULT 'active'"],
      ['active_host_kind', 'TEXT'],
      ['active_host_id', 'TEXT'],
      ['target_instance_id', 'TEXT'],
      ['lease_epoch', 'INTEGER NOT NULL DEFAULT 1'],
      ['current_root_digest', 'TEXT'],
      ['target_cwd', 'TEXT'],
      ['is_scratch', 'INTEGER NOT NULL DEFAULT 0'],
    ];
    for (const [colName, colDef] of missingSessionCols) {
      if (!sessionColumns.some((col) => col.name === colName)) {
        rawSqlite.exec(`ALTER TABLE space_sessions ADD COLUMN ${colName} ${colDef}`);
      }
    }
  }
  const switchColumns = rawSqlite
    .prepare('PRAGMA table_info(execution_switches)')
    .all() as Array<{ name?: string }>;
  if (switchColumns.length > 0) {
    const missingSwitchCols: Array<[string, string]> = [
      ['watermarks_json', 'TEXT'],
      ['activation_status', 'TEXT'],
      ['bot_state_status', 'TEXT'],
      ['activated_at_ms', 'INTEGER'],
      ['server_epoch', 'INTEGER'],
    ];
    for (const [colName, colDef] of missingSwitchCols) {
      if (!switchColumns.some((col) => col.name === colName)) {
        rawSqlite.exec(`ALTER TABLE execution_switches ADD COLUMN ${colName} ${colDef}`);
      }
    }
  }
  const botPlacementColumns = rawSqlite
    .prepare('PRAGMA table_info(bot_placements)')
    .all() as Array<{ name?: string }>;
  if (
    botPlacementColumns.length > 0 &&
    !botPlacementColumns.some((col) => col.name === 'snapshot_revision')
  ) {
    rawSqlite.exec(
      'ALTER TABLE bot_placements ADD COLUMN snapshot_revision INTEGER NOT NULL DEFAULT 1',
    );
  }
  const confirmationColumns = rawSqlite
    .prepare('PRAGMA table_info(confirmation_requests)')
    .all() as Array<{ name?: string }>;
  if (confirmationColumns.length > 0) {
    const missingConfirmCols: Array<[string, string]> = [
      ['action_digest', 'TEXT'],
      ['lease_epoch', 'INTEGER'],
      ['consumed_at_ms', 'INTEGER'],
      ['consumed_by_host', 'TEXT'],
    ];
    for (const [colName, colDef] of missingConfirmCols) {
      if (!confirmationColumns.some((col) => col.name === colName)) {
        rawSqlite.exec(`ALTER TABLE confirmation_requests ADD COLUMN ${colName} ${colDef}`);
      }
    }
  }
}

export function createSqliteDatabase(sqlitePath: string): DatabaseHandle {
  if (sqlitePath !== ':memory:') {
    mkdirSync(dirname(sqlitePath), { recursive: true });
  }
  const rawSqlite = new Database(sqlitePath);
  try {
    rawSqlite.pragma('journal_mode = WAL');
    rawSqlite.pragma('foreign_keys = ON');
    rawSqlite.pragma('recursive_triggers = ON');
    rawSqlite.pragma('busy_timeout = 5000');
    rawSqlite.exec(SQLITE_BOOTSTRAP_SQL);
    ensureSqliteColumns(rawSqlite);
  } catch (err) {
    try {
      rawSqlite.close();
    } catch {
      // Preserve original initialization error
    }
    throw err;
  }

  const db = drizzleSqlite(rawSqlite, { schema });
  return {
    dialect: 'sqlite',
    db,
    rawSqlite,
    async ping() {
      rawSqlite.prepare('SELECT 1 AS ok').get();
    },
    async migrate() {
      rawSqlite.exec(SQLITE_BOOTSTRAP_SQL);
      ensureSqliteColumns(rawSqlite);
    },
    async close() {
      rawSqlite.close();
    },
  };
}

/**
 * PostgreSQL driver configuration factory for official cloud multi-tenant deployment.
 */
export function createPostgresDatabase(
  databaseUrl: string,
  options: { pool?: PgPoolLike } = {},
): PostgresDatabaseHandle {
  const pool: PgPoolLike = options.pool ?? new Pool({ connectionString: databaseUrl });
  const db = drizzlePg(pool as Pool, { schema: pgSchema });
  return {
    dialect: 'postgresql',
    db,
    pool,
    async ping() {
      await pool.query('SELECT 1 AS ok');
    },
    async migrate(extraMigrations) {
      return runPgMigrations(pool, { extraMigrations });
    },
    async close() {
      await pool.end();
    },
  };
}

export function createDatabaseFromConfig(
  config: WisleCloudConfig,
  options: { pgPool?: PgPoolLike } = {},
): AnyDatabaseHandle {
  if (config.dbDialect === 'postgresql') {
    if (!config.databaseUrl && !options.pgPool) {
      throw new Error('DATABASE_URL is required when dbDialect is postgresql');
    }
    return createPostgresDatabase(config.databaseUrl ?? '', { pool: options.pgPool });
  }
  return createSqliteDatabase(config.sqlitePath);
}

/**
 * Asynchronous unified database initializer: opens the configured engine,
 * executes idempotent schema migrations (including PG DDL), and verifies connectivity.
 */
export async function initializeDatabaseFromConfig(
  config: WisleCloudConfig,
  options: {
    pgPool?: PgPoolLike;
    runMigrations?: boolean;
    extraPgMigrations?: readonly PgMigration[];
  } = {},
): Promise<AnyDatabaseHandle> {
  const handle = createDatabaseFromConfig(config, { pgPool: options.pgPool });
  try {
    if (options.runMigrations !== false) {
      if (handle.dialect === 'postgresql') {
        await handle.migrate(options.extraPgMigrations);
      } else {
        await handle.migrate();
      }
    }
    await handle.ping();
    return handle;
  } catch (err) {
    await handle.close().catch(() => {});
    throw err;
  }
}

export async function checkDatabaseHealth(handle: AnyDatabaseHandle): Promise<DatabaseHealthStatus> {
  const startedAt = Date.now();
  try {
    await handle.ping();
    return {
      ok: true,
      dialect: handle.dialect,
      latencyMs: Math.max(0, Date.now() - startedAt),
    };
  } catch (err) {
    return {
      ok: false,
      dialect: handle.dialect,
      latencyMs: Math.max(0, Date.now() - startedAt),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export { schema, pgSchema };
