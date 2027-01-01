import { createHash } from 'node:crypto';

export interface PgQueryResult<R = Record<string, unknown>> {
  rows: R[];
  rowCount?: number | null;
}

export interface PgPoolClientLike {
  query<R = Record<string, unknown>>(
    sql: string | { text: string; rowMode?: string },
    params?: unknown[],
  ): Promise<PgQueryResult<R>>;
  release(err?: Error | boolean): void;
}

export interface PgPoolLike {
  query<R = Record<string, unknown>>(
    sql: string | { text: string; rowMode?: string },
    params?: unknown[],
  ): Promise<PgQueryResult<R>>;
  connect?: () => Promise<PgPoolClientLike>;
  end: () => Promise<void>;
}

export interface PgMigration {
  id: string;
  name: string;
  statements: readonly string[];
  acceptedHistoricalChecksums?: readonly string[];
}

export interface PgMigrationResult {
  applied: string[];
  skipped: string[];
  total: number;
}

const MIGRATIONS_TABLE_DDL = `
CREATE TABLE IF NOT EXISTS wisle_schema_migrations (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at_ms BIGINT NOT NULL
)`;

/**
 * Core Wisle-Cloud PostgreSQL DDL aligned 1:1 with src/db/pg-schema.ts.
 * Additional Wave 3 feature tables (billing, external_oauth_states, session_bundles)
 * can be appended cleanly as subsequent migration entries (e.g. 0004_*).
 */
export const PG_CORE_MIGRATIONS: readonly PgMigration[] = [
  {
    id: '0001_core_identity_spaces',
    name: 'Core users, spaces, space_members, and OAuth/session tables',
    statements: [
      `CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY NOT NULL,
  username TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  password_hash TEXT,
  auth_provider TEXT NOT NULL,
  external_subject TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS users_username_uq ON users(username)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS users_email_uq ON users(email)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS users_provider_subject_uq ON users(auth_provider, external_subject)`,
      `CREATE TABLE IF NOT EXISTS spaces (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  max_members INTEGER NOT NULL DEFAULT 10,
  block_server_fallback BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE TABLE IF NOT EXISTS space_members (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS space_members_space_user_uq ON space_members(space_id, user_id)`,
      `CREATE TABLE IF NOT EXISTS auth_pkce_codes (
  code TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL,
  scope TEXT NOT NULL,
  state TEXT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  consumed_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE TABLE IF NOT EXISTS auth_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  family_id TEXT NOT NULL,
  refresh_token_hash TEXT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS auth_sessions_refresh_hash_uq ON auth_sessions(refresh_token_hash)`,
    ],
  },
  {
    id: '0002_credentials_devices',
    name: 'Encrypted credential vault, devices tunnel registry, and MCP OAuth states',
    statements: [
      `CREATE TABLE IF NOT EXISTS credentials (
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
  status TEXT NOT NULL DEFAULT 'active',
  expires_at_ms BIGINT,
  refresh_version INTEGER NOT NULL DEFAULT 1,
  refresh_lease_owner TEXT,
  refresh_lease_until_ms BIGINT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS credentials_owner_scope_idx ON credentials(owner_user_id, scope)`,
      `CREATE INDEX IF NOT EXISTS credentials_space_idx ON credentials(space_id)`,
      `CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  platform TEXT NOT NULL,
  arch TEXT NOT NULL,
  client_version TEXT NOT NULL,
  protocol_version TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  capabilities_json TEXT NOT NULL,
  trust_mode TEXT NOT NULL DEFAULT 'enforce',
  seal_intact BOOLEAN NOT NULL DEFAULT true,
  last_seen_at_ms BIGINT,
  revoked_at_ms BIGINT,
  tombstone_reason TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS devices_space_idx ON devices(space_id)`,
      `CREATE TABLE IF NOT EXISTS mcp_oauth_states (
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
  expires_at_ms BIGINT NOT NULL,
  consumed_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL
)`,
    ],
  },
  {
    id: '0003_runtime_sessions_handoffs_confirmations',
    name: 'Space runtimes, sessions, events, handoffs, confirmations, and standing grants',
    statements: [
      `CREATE TABLE IF NOT EXISTS space_runtimes (
  space_id TEXT PRIMARY KEY NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  execution_mode TEXT NOT NULL,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  target_device_id TEXT,
  config_json TEXT NOT NULL,
  last_active_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE TABLE IF NOT EXISTS handoff_snapshots (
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
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS handoff_snapshots_space_idx ON handoff_snapshots(space_id)`,
      `CREATE TABLE IF NOT EXISTS space_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  workspace_id TEXT,
  logical_repo_key TEXT,
  branch TEXT,
  archived BOOLEAN NOT NULL DEFAULT false,
  running BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS space_sessions_space_idx ON space_sessions(space_id)`,
      `CREATE TABLE IF NOT EXISTS space_session_events (
  id TEXT PRIMARY KEY NOT NULL,
  session_id TEXT NOT NULL REFERENCES space_sessions(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  type TEXT NOT NULL,
  data_json TEXT NOT NULL,
  surface_op_json TEXT,
  ignorable BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS session_events_session_seq_uq ON space_session_events(session_id, seq)`,
      `CREATE TABLE IF NOT EXISTS confirmation_requests (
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
  decided_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS confirmation_requests_space_status_idx ON confirmation_requests(space_id, status)`,
      `CREATE TABLE IF NOT EXISTS standing_grants (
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
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT
)`,
      `CREATE INDEX IF NOT EXISTS standing_grants_space_idx ON standing_grants(space_id)`,
      `CREATE TABLE IF NOT EXISTS handoff_packs (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  storage_path TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS handoff_packs_expires_idx ON handoff_packs(expires_at_ms)`,
    ],
  },
  {
    id: '0004_phase2_billing_oauth_bundles',
    name: 'External OAuth identities/states, billing ledger/usage, and portable session bundles',
    statements: [
      `CREATE TABLE IF NOT EXISTS external_identities (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL,
  external_subject TEXT NOT NULL,
  email TEXT,
  email_verified BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS external_identities_provider_subject_uq ON external_identities(provider_id, external_subject)`,
      `CREATE TABLE IF NOT EXISTS external_oauth_states (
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
  expires_at_ms BIGINT NOT NULL,
  consumed_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE TABLE IF NOT EXISTS billing_accounts (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  currency TEXT NOT NULL DEFAULT 'USD',
  balance_cents INTEGER NOT NULL DEFAULT 0,
  quota_limit_cents INTEGER,
  used_this_period_cents INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  period_start_ms BIGINT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS billing_accounts_owner_uq ON billing_accounts(owner_user_id)`,
      `CREATE TABLE IF NOT EXISTS billing_ledger (
  id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL REFERENCES billing_accounts(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT REFERENCES spaces(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  balance_after_cents INTEGER NOT NULL,
  currency TEXT NOT NULL DEFAULT 'USD',
  idempotency_key TEXT,
  description TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS billing_ledger_account_idem_uq ON billing_ledger(account_id, idempotency_key)`,
      `CREATE TABLE IF NOT EXISTS usage_records (
  id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL REFERENCES billing_accounts(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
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
  idempotency_key TEXT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS usage_records_account_idem_uq ON usage_records(account_id, idempotency_key)`,
      `CREATE TABLE IF NOT EXISTS session_bundles (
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
  created_at_ms BIGINT NOT NULL
)`,
    ],
  },
  {
    id: '0004_user_avatar_url',
    name: 'Add optional avatar_url column to users',
    statements: [
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT`,
    ],
  },
  {
    id: '0005_subscription_system',
    name: 'Subscription plans, redemption codes, redemption records, attachment blob accounting, and nullable spaces.sandbox_machine_size',
    statements: [
      `ALTER TABLE spaces ADD COLUMN IF NOT EXISTS sandbox_machine_size TEXT`,
      `CREATE TABLE IF NOT EXISTS subscriptions (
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
  current_period_start_ms BIGINT NOT NULL,
  current_period_end_ms BIGINT,
  external_order_id TEXT,
  note TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_owner_uq ON subscriptions(owner_user_id)`,
      `ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS overage_minutes_in_period INTEGER NOT NULL DEFAULT 0`,
      `ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS overage_billed_cents_in_period INTEGER NOT NULL DEFAULT 0`,
      `CREATE TABLE IF NOT EXISTS redemption_codes (
  id TEXT PRIMARY KEY NOT NULL,
  code_hash TEXT NOT NULL,
  code_hint TEXT NOT NULL DEFAULT '',
  plan_id TEXT NOT NULL,
  duration_days INTEGER NOT NULL DEFAULT 30,
  max_redemptions INTEGER NOT NULL DEFAULT 1,
  redeemed_count INTEGER NOT NULL DEFAULT 0,
  disabled BOOLEAN NOT NULL DEFAULT false,
  expires_at_ms BIGINT,
  note TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS redemption_codes_hash_uq ON redemption_codes(code_hash)`,
      `CREATE TABLE IF NOT EXISTS subscription_redemptions (
  id TEXT PRIMARY KEY NOT NULL,
  code_id TEXT NOT NULL REFERENCES redemption_codes(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL,
  duration_days INTEGER NOT NULL,
  granted_minutes INTEGER NOT NULL,
  action TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS subscription_redemptions_code_user_uq ON subscription_redemptions(code_id, user_id)`,
      `CREATE TABLE IF NOT EXISTS space_attachment_blobs (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  byte_size INTEGER NOT NULL,
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, sha256)
)`,
      `CREATE INDEX IF NOT EXISTS space_attachment_blobs_owner_idx ON space_attachment_blobs(execution_owner_id)`,
      `CREATE TABLE IF NOT EXISTS pending_sandbox_settlements (
  idempotency_key TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  runner_id TEXT NOT NULL,
  execution_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  machine_size TEXT NOT NULL,
  started_at_ms BIGINT NOT NULL,
  ended_at_ms BIGINT NOT NULL,
  duration_seconds INTEGER NOT NULL,
  reason TEXT NOT NULL,
  billing_run_id TEXT NOT NULL,
  slice_seq INTEGER NOT NULL,
  entitlement_period_start_ms BIGINT,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS pending_sandbox_settlements_created_idx ON pending_sandbox_settlements(created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS subscription_periods (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL,
  included_compute_minutes INTEGER NOT NULL,
  used_compute_minutes INTEGER NOT NULL,
  overage_minutes INTEGER NOT NULL DEFAULT 0,
  overage_billed_cents INTEGER NOT NULL DEFAULT 0,
  period_start_ms BIGINT NOT NULL,
  period_end_ms BIGINT NOT NULL,
  archived_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS subscription_periods_owner_start_idx ON subscription_periods(owner_user_id, period_start_ms)`,
      `ALTER TABLE billing_ledger ADD COLUMN IF NOT EXISTS actor_type TEXT NOT NULL DEFAULT 'user'`,
      `ALTER TABLE usage_records ADD COLUMN IF NOT EXISTS actor_type TEXT NOT NULL DEFAULT 'user'`,
      `ALTER TABLE usage_records ADD COLUMN IF NOT EXISTS slice_ended_at_ms BIGINT`,
    ],
  },
  {
    id: '0006_admin_console',
    name: 'Admin console immutable audit logs and versioned site config revisions',
    acceptedHistoricalChecksums: [
      'a483d47d76014a2602c56eb5f265bf4103a3fac9c5d633a67b925ebd9ccce1e1',
    ],
    statements: [
      `CREATE TABLE IF NOT EXISTS admin_audit_logs (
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
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS admin_audit_logs_created_idx ON admin_audit_logs(created_at_ms)`,
      `CREATE INDEX IF NOT EXISTS admin_audit_logs_action_idx ON admin_audit_logs(action, created_at_ms)`,
      `CREATE INDEX IF NOT EXISTS admin_audit_logs_target_idx ON admin_audit_logs(target_type, target_id)`,
      `CREATE TABLE IF NOT EXISTS site_config_revisions (
  id TEXT PRIMARY KEY NOT NULL,
  config_key TEXT NOT NULL DEFAULT 'official_site',
  version INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by_label TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS site_config_revisions_key_ver_uq ON site_config_revisions(config_key, version)`,
    ],
  },
  {
    id: '0007_federated_nodes_and_oidc_idp',
    name: 'Federated user-linked servers directory and OIDC Identity Provider tables',
    statements: [
      `CREATE TABLE IF NOT EXISTS user_linked_servers (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  server_origin TEXT NOT NULL,
  server_id TEXT,
  oidc_provider_id TEXT NOT NULL DEFAULT 'wisle',
  oidc_client_id TEXT NOT NULL UNIQUE,
  oidc_client_secret_hash TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  allow_any_wisle_user BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  last_used_at_ms BIGINT
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS user_linked_servers_owner_origin_uq ON user_linked_servers(owner_user_id, server_origin)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS user_linked_servers_client_id_uq ON user_linked_servers(oidc_client_id)`,
      `CREATE INDEX IF NOT EXISTS user_linked_servers_owner_idx ON user_linked_servers(owner_user_id)`,
      `CREATE TABLE IF NOT EXISTS oidc_idp_codes (
  code_hash TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL REFERENCES user_linked_servers(oidc_client_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  nonce TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  expires_at_ms BIGINT NOT NULL,
  consumed_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS oidc_idp_codes_expires_idx ON oidc_idp_codes(expires_at_ms)`,
      `CREATE TABLE IF NOT EXISTS oidc_idp_keys (
  kid TEXT PRIMARY KEY NOT NULL,
  alg TEXT NOT NULL DEFAULT 'RS256',
  public_jwk_json TEXT NOT NULL,
  private_jwk_enc_json TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT true,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS oidc_idp_keys_active_created_idx ON oidc_idp_keys(active, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS oidc_idp_external_states (
  external_state TEXT PRIMARY KEY NOT NULL REFERENCES external_oauth_states(state) ON DELETE CASCADE,
  oidc_client_id TEXT NOT NULL,
  oidc_redirect_uri TEXT NOT NULL,
  oidc_scope TEXT NOT NULL,
  oidc_state TEXT NOT NULL,
  oidc_nonce TEXT NOT NULL,
  oidc_code_challenge TEXT NOT NULL,
  oidc_code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  created_at_ms BIGINT NOT NULL
)`,
    ],
  },
  {
    id: '0008_admin_hardening',
    name: 'Append-only audit triggers, session auth provenance columns, and durable admin external operations',
    statements: [
      `CREATE OR REPLACE FUNCTION wisle_admin_audit_logs_append_only() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'UPDATE'
     AND OLD.actor_user_id IS NOT NULL
     AND NEW.actor_user_id IS NULL
     AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id)
     AND NEW.id = OLD.id
     AND NEW.actor_type = OLD.actor_type
     AND NEW.actor_label = OLD.actor_label
     AND NEW.action = OLD.action
     AND NEW.target_type = OLD.target_type
     AND NEW.target_id IS NOT DISTINCT FROM OLD.target_id
     AND NEW.summary = OLD.summary
     AND NEW.payload_json = OLD.payload_json
     AND NEW.request_id IS NOT DISTINCT FROM OLD.request_id
     AND NEW.created_at_ms = OLD.created_at_ms THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'admin_audit_logs is append-only';
END;
$$ LANGUAGE plpgsql`,
      `DROP TRIGGER IF EXISTS admin_audit_logs_append_only_trg ON admin_audit_logs`,
      `CREATE TRIGGER admin_audit_logs_append_only_trg BEFORE UPDATE OR DELETE ON admin_audit_logs FOR EACH ROW EXECUTE FUNCTION wisle_admin_audit_logs_append_only()`,
      `ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'password'`,
      `ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS auth_provider_id TEXT`,
      `ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS auth_external_subject TEXT`,
      `ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS auth_verified_email TEXT`,
      `ALTER TABLE auth_pkce_codes ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'password'`,
      `ALTER TABLE auth_pkce_codes ADD COLUMN IF NOT EXISTS auth_provider_id TEXT`,
      `ALTER TABLE auth_pkce_codes ADD COLUMN IF NOT EXISTS auth_external_subject TEXT`,
      `ALTER TABLE auth_pkce_codes ADD COLUMN IF NOT EXISTS auth_verified_email TEXT`,
      `CREATE TABLE IF NOT EXISTS admin_external_operations (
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
  audit_finalized_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS admin_external_operations_pending_idx ON admin_external_operations(audit_finalized_at_ms, created_at_ms)`,
      `CREATE INDEX IF NOT EXISTS admin_external_operations_target_idx ON admin_external_operations(operation_type, target_id)`,
    ],
  },
  {
    id: '0009_federation_oidc_provenance',
    name: 'Persist session authentication provenance columns on federation OIDC authorization codes',
    statements: [
      `ALTER TABLE oidc_idp_codes ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'password'`,
      `ALTER TABLE oidc_idp_codes ADD COLUMN IF NOT EXISTS auth_provider_id TEXT`,
      `ALTER TABLE oidc_idp_codes ADD COLUMN IF NOT EXISTS auth_external_subject TEXT`,
      `ALTER TABLE oidc_idp_codes ADD COLUMN IF NOT EXISTS auth_verified_email TEXT`,
    ],
  },
  {
    id: '0010_auth_refresh_rotations',
    name: 'Persist idempotent short-lived refresh token rotation results per session generation',
    statements: [
      `CREATE TABLE IF NOT EXISTS auth_refresh_rotations (
  old_session_id TEXT PRIMARY KEY NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  family_id TEXT NOT NULL,
  idempotency_key_hash TEXT NOT NULL,
  new_session_id TEXT NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
  encrypted_result_json TEXT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS auth_refresh_rotations_expires_idx ON auth_refresh_rotations(expires_at_ms)`,
      `CREATE INDEX IF NOT EXISTS auth_refresh_rotations_family_idx ON auth_refresh_rotations(family_id)`,
    ],
  },
  {
    id: '0011_execution_switches_and_placements',
    name: 'Persist execution_switches, bot_placements, and extended space_sessions placement/visibility columns',
    statements: [
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS owner_tag TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS bot_id TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS logical_chat_id TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS generation INTEGER NOT NULL DEFAULT 1`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS visibility_state TEXT NOT NULL DEFAULT 'active'`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS active_host_kind TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS active_host_id TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS target_instance_id TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS lease_epoch INTEGER NOT NULL DEFAULT 1`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS current_root_digest TEXT`,
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS target_cwd TEXT`,
      `CREATE TABLE IF NOT EXISTS execution_switches (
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
  error_code TEXT,
  error_message TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS execution_switches_space_resource_idx ON execution_switches(space_id, resource_kind, resource_id)`,
      `CREATE INDEX IF NOT EXISTS execution_switches_space_state_idx ON execution_switches(space_id, state, updated_at_ms)`,
      `CREATE TABLE IF NOT EXISTS bot_placements (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  folder TEXT NOT NULL,
  name TEXT NOT NULL,
  active_host_kind TEXT NOT NULL DEFAULT 'local',
  active_host_id TEXT,
  target_instance_id TEXT,
  lease_epoch INTEGER NOT NULL DEFAULT 1,
  lease_expires_at_ms BIGINT,
  current_root_digest TEXT,
  home_logical_chat_id TEXT,
  active_raw_session_id TEXT,
  host_state TEXT NOT NULL DEFAULT 'active',
  auto_failover_enabled BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, bot_id)
)`,
      `CREATE INDEX IF NOT EXISTS bot_placements_space_host_idx ON bot_placements(space_id, active_host_kind)`,
    ],
  },
  {
    id: '0012_bot_fencing_and_revisions',
    name: 'Add snapshot_revision to bot_placements and create bot_cron_slot_claims table for cross-epoch cron fencing',
    statements: [
      `ALTER TABLE bot_placements ADD COLUMN IF NOT EXISTS snapshot_revision INTEGER NOT NULL DEFAULT 1`,
      `CREATE TABLE IF NOT EXISTS bot_cron_slot_claims (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  automation_id TEXT NOT NULL,
  slot_at TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  host_id TEXT,
  claimed_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, bot_id, automation_id, slot_at)
)`,
      `CREATE INDEX IF NOT EXISTS bot_cron_slot_claims_space_bot_idx ON bot_cron_slot_claims(space_id, bot_id, claimed_at_ms)`,
    ],
  },
  {
    id: '0013_phase2_resident',
    name: 'Add bot_wake_schedules, bot_worker_receipts, bot_group_deliveries, and atomic approval consumption columns',
    statements: [
      `ALTER TABLE confirmation_requests ADD COLUMN IF NOT EXISTS action_digest TEXT`,
      `ALTER TABLE confirmation_requests ADD COLUMN IF NOT EXISTS lease_epoch INTEGER`,
      `ALTER TABLE confirmation_requests ADD COLUMN IF NOT EXISTS consumed_at_ms BIGINT`,
      `ALTER TABLE confirmation_requests ADD COLUMN IF NOT EXISTS consumed_by_host TEXT`,
      `CREATE TABLE IF NOT EXISTS bot_wake_schedules (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  automation_id TEXT NOT NULL,
  next_run_at_ms BIGINT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT true,
  definition_version INTEGER NOT NULL DEFAULT 1,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, bot_id, automation_id)
)`,
      `CREATE INDEX IF NOT EXISTS bot_wake_schedules_due_idx ON bot_wake_schedules(space_id, enabled, next_run_at_ms)`,
      `CREATE TABLE IF NOT EXISTS bot_worker_receipts (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  dispatch_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  result_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, dispatch_id)
)`,
      `CREATE INDEX IF NOT EXISTS bot_worker_receipts_space_bot_idx ON bot_worker_receipts(space_id, bot_id, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS bot_group_deliveries (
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
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, group_id, delivery_id)
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS bot_group_deliveries_group_seq_uq ON bot_group_deliveries(space_id, group_id, seq)`,
    ],
  },
  {
    id: '0014_phase3_failover_im_reconcile',
    name: 'Add bot_checkpoints, im_inbox_events, im_outbound_receipts, and bot_reconcile_conflicts for Phase 3 failover and IM gateway',
    statements: [
      `CREATE TABLE IF NOT EXISTS bot_checkpoints (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  lease_epoch INTEGER NOT NULL,
  root_digest TEXT NOT NULL,
  watermarks_json TEXT NOT NULL DEFAULT '{}',
  replicated_to_cloud BOOLEAN NOT NULL DEFAULT false,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS bot_checkpoints_space_bot_created_idx ON bot_checkpoints(space_id, bot_id, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS im_inbox_events (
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
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS im_inbox_events_scope_uq ON im_inbox_events(space_id, channel, account_id, conversation_id, event_id)`,
      `CREATE INDEX IF NOT EXISTS im_inbox_events_space_bot_idx ON im_inbox_events(space_id, bot_id, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS im_outbound_receipts (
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
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS im_outbound_receipts_biz_uq ON im_outbound_receipts(space_id, bot_id, channel, business_key)`,
      `CREATE INDEX IF NOT EXISTS im_outbound_receipts_status_idx ON im_outbound_receipts(space_id, status, updated_at_ms)`,
      `CREATE TABLE IF NOT EXISTS bot_reconcile_conflicts (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  bot_id TEXT NOT NULL,
  base_root_digest TEXT,
  data_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  payload_json TEXT NOT NULL,
  resolution_json TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS bot_reconcile_conflicts_space_bot_idx ON bot_reconcile_conflicts(space_id, bot_id, status, created_at_ms)`,
    ],
  },
  {
    id: '0015_account_remote_grants',
    name: 'account_remote_grants',
    statements: [
      `CREATE TABLE IF NOT EXISTS account_remote_invitations (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  target_identifier TEXT,
  code_hash TEXT NOT NULL,
  code_hint TEXT NOT NULL,
  note TEXT,
  grant_expires_in_days INTEGER,
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at_ms BIGINT NOT NULL,
  accepted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  accepted_at_ms BIGINT,
  revoked_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS account_remote_invitations_code_hash_uq ON account_remote_invitations(code_hash)`,
      `CREATE INDEX IF NOT EXISTS account_remote_invitations_owner_idx ON account_remote_invitations(owner_user_id, status, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS account_remote_grants (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grantee_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  invitation_id TEXT REFERENCES account_remote_invitations(id) ON DELETE SET NULL,
  note TEXT,
  expires_at_ms BIGINT,
  revoked_at_ms BIGINT,
  revoked_reason TEXT,
  last_used_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS account_remote_grants_owner_idx ON account_remote_grants(owner_user_id, revoked_at_ms, created_at_ms)`,
      `CREATE INDEX IF NOT EXISTS account_remote_grants_grantee_idx ON account_remote_grants(grantee_user_id, revoked_at_ms, created_at_ms)`,
      `CREATE INDEX IF NOT EXISTS account_remote_grants_device_idx ON account_remote_grants(device_id, revoked_at_ms)`,
    ],
  },
  {
    id: '0016_cloud_sharing_and_platform',
    name: 'Add cloud sharing control-plane columns, Plane B companion sync tables, audit logs, workspace location CAS, and space invitations',
    statements: [
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_epoch INTEGER NOT NULL DEFAULT 1`,
      `ALTER TABLE devices ADD COLUMN IF NOT EXISTS machine_id TEXT`,
      `ALTER TABLE devices ADD COLUMN IF NOT EXISTS cloud_share_enabled BOOLEAN NOT NULL DEFAULT false`,
      `ALTER TABLE devices ADD COLUMN IF NOT EXISTS share_capabilities_json TEXT NOT NULL DEFAULT '["conversations","workspaces","bots","streams"]'`,
      `ALTER TABLE devices ADD COLUMN IF NOT EXISTS hostname TEXT`,
      `ALTER TABLE devices ADD COLUMN IF NOT EXISTS alias TEXT`,
      `CREATE INDEX IF NOT EXISTS devices_owner_machine_idx ON devices(owner_user_id, machine_id)`,
      `ALTER TABLE credentials ADD COLUMN IF NOT EXISTS env_keys_json TEXT NOT NULL DEFAULT '[]'`,
      `ALTER TABLE credentials ADD COLUMN IF NOT EXISTS dek_wrapped TEXT`,
      `ALTER TABLE credentials ADD COLUMN IF NOT EXISTS dek_iv TEXT`,
      `ALTER TABLE credentials ADD COLUMN IF NOT EXISTS dek_auth_tag TEXT`,
      `ALTER TABLE credentials ADD COLUMN IF NOT EXISTS key_version INTEGER NOT NULL DEFAULT 1`,
      `CREATE TABLE IF NOT EXISTS account_profile_domains (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  domain TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  etag TEXT NOT NULL,
  schema_version INTEGER NOT NULL DEFAULT 1,
  payload_json TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, domain)
)`,
      `CREATE INDEX IF NOT EXISTS account_profile_domains_owner_domain_idx ON account_profile_domains(owner_user_id, domain)`,
      `CREATE TABLE IF NOT EXISTS space_drive_artifacts (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  artifact_path TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  etag TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  storage_path TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, artifact_path)
)`,
      `CREATE INDEX IF NOT EXISTS space_drive_artifacts_owner_space_idx ON space_drive_artifacts(owner_user_id, space_id)`,
      `CREATE TABLE IF NOT EXISTS account_e2ee_vaults (
  space_id TEXT PRIMARY KEY NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  etag TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS account_e2ee_vaults_owner_uq ON account_e2ee_vaults(owner_user_id)`,
      `CREATE TABLE IF NOT EXISTS credential_unseal_audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT,
  credential_id TEXT NOT NULL,
  space_id TEXT,
  outcome TEXT NOT NULL,
  error_code TEXT,
  ip TEXT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS credential_unseal_audit_logs_actor_created_idx ON credential_unseal_audit_logs(actor_user_id, created_at_ms)`,
      `CREATE INDEX IF NOT EXISTS credential_unseal_audit_logs_cred_created_idx ON credential_unseal_audit_logs(credential_id, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS device_cloud_share_audit_logs (
  id TEXT PRIMARY KEY NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  machine_id TEXT,
  enabled BOOLEAN NOT NULL,
  share_capabilities_json TEXT NOT NULL DEFAULT '[]',
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE INDEX IF NOT EXISTS device_cloud_share_audit_logs_actor_created_idx ON device_cloud_share_audit_logs(actor_user_id, created_at_ms)`,
      `CREATE TABLE IF NOT EXISTS workspace_locations (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  workspace_key TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL,
  generation INTEGER NOT NULL DEFAULT 1,
  auth_epoch INTEGER NOT NULL DEFAULT 1,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, workspace_key)
)`,
      `CREATE INDEX IF NOT EXISTS workspace_locations_owner_space_idx ON workspace_locations(owner_user_id, space_id)`,
      `CREATE TABLE IF NOT EXISTS workspace_location_cas_ops (
  idempotency_key TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  workspace_key TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE TABLE IF NOT EXISTS space_invitations (
  id TEXT PRIMARY KEY NOT NULL,
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  inviter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT,
  created_at_ms BIGINT NOT NULL
)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS space_invitations_code_hash_uq ON space_invitations(code_hash)`,
      `CREATE INDEX IF NOT EXISTS space_invitations_space_created_idx ON space_invitations(space_id, created_at_ms)`,
    ],
  },
  {
    id: '0017_space_workspaces_cache',
    name: 'Persist real cloud sandbox workspace directories in space_workspaces cache table',
    statements: [
      `CREATE TABLE IF NOT EXISTS space_workspaces (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL,
  title TEXT NOT NULL,
  path TEXT NOT NULL,
  git_remote_key TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, workspace_id)
)`,
      `CREATE INDEX IF NOT EXISTS space_workspaces_space_updated_idx ON space_workspaces(space_id, updated_at_ms)`,
    ],
  },
  {
    id: '0018_session_event_sources',
    name: 'Preserve source-event references and fence the writer during session transfers',
    statements: [
      `ALTER TABLE space_session_events ADD COLUMN IF NOT EXISTS source_event_seqs_json TEXT`,
      `CREATE TABLE IF NOT EXISTS session_transfer_fences (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL,
  operation_id TEXT NOT NULL UNIQUE REFERENCES execution_switches(operation_id) ON DELETE CASCADE,
  PRIMARY KEY (space_id, session_id)
)`,
    ],
  },
  {
    id: '0019_workspace_membership',
    name: 'Preserve cloud project membership across runtime sleep and transfer',
    statements: [
      `ALTER TABLE space_workspaces ADD COLUMN IF NOT EXISTS session_ids_json TEXT NOT NULL DEFAULT '[]'`,
    ],
  },
  {
    id: '0020_space_session_catalog',
    name: 'Keep a scoped session directory for offline browsing without starting a sandbox',
    statements: [
      `CREATE TABLE IF NOT EXISTS space_session_catalog (
  space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL,
  title TEXT NOT NULL,
  workspace_id TEXT,
  blank BOOLEAN NOT NULL,
  is_scratch BOOLEAN NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (space_id, session_id)
)`,
    ],
  },
  {
    id: '0021_space_sidebar_state',
    name: 'Retain archive and pin order and classify sessions by their own space scratch directory',
    statements: [
      `ALTER TABLE space_session_catalog ADD COLUMN IF NOT EXISTS cwd TEXT`,
      `CREATE TABLE IF NOT EXISTS space_sidebar_state (
  space_id TEXT PRIMARY KEY REFERENCES spaces(id) ON DELETE CASCADE,
  pinned_ids_json TEXT NOT NULL DEFAULT '[]',
  archived_ids_json TEXT NOT NULL DEFAULT '[]',
  scratch_cwd TEXT
)`,
    ],
  },
  {
    id: '0022_session_scratch',
    name: 'Preserve no-directory session identity independently of host path spelling',
    statements: [
      `ALTER TABLE space_sessions ADD COLUMN IF NOT EXISTS is_scratch BOOLEAN NOT NULL DEFAULT FALSE`,
    ],
  },
];

export const PG_CORE_DDL_STATEMENTS: readonly string[] = PG_CORE_MIGRATIONS.flatMap(
  (m) => m.statements,
);

export function computeMigrationChecksum(statements: readonly string[]): string {
  return createHash('sha256').update(statements.join(';\n'), 'utf8').digest('hex');
}

async function runInMigrationClient(
  pool: PgPoolLike,
  fn: (queryFn: PgPoolLike['query']) => Promise<void>,
): Promise<void> {
  if (typeof pool.connect === 'function') {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await fn((sql, params) => client.query(sql, params));
      await client.query('COMMIT');
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original migration failure
      }
      throw err;
    } finally {
      client.release();
    }
    return;
  }

  await fn((sql, params) => pool.query(sql, params));
}

/**
 * Execute Wisle-Cloud PostgreSQL DDL migrations idempotently.
 * Tracks applied revisions and SHA-256 checksums in wisle_schema_migrations.
 */
export async function runPgMigrations(
  pool: PgPoolLike,
  options: {
    extraMigrations?: readonly PgMigration[];
    now?: () => number;
  } = {},
): Promise<PgMigrationResult> {
  const migrations = [...PG_CORE_MIGRATIONS, ...(options.extraMigrations ?? [])];
  const nowFn = options.now ?? Date.now;

  await pool.query(MIGRATIONS_TABLE_DDL);
  const existingRes = await pool.query<{ id: string; checksum: string }>(
    'SELECT id, checksum FROM wisle_schema_migrations',
  );
  const existingById = new Map<string, string>();
  for (const row of existingRes.rows) {
    existingById.set(row.id, row.checksum);
  }

  const applied: string[] = [];
  const skipped: string[] = [];

  for (const migration of migrations) {
    const checksum = computeMigrationChecksum(migration.statements);
    const recordedChecksum = existingById.get(migration.id);
    if (recordedChecksum !== undefined) {
      const checksumMatches =
        recordedChecksum === checksum ||
        Boolean(migration.acceptedHistoricalChecksums?.includes(recordedChecksum));
      if (!checksumMatches) {
        throw new Error(
          `PostgreSQL migration checksum mismatch for ${migration.id}: expected ${checksum}, recorded ${recordedChecksum}`,
        );
      }
      skipped.push(migration.id);
      continue;
    }

    await runInMigrationClient(pool, async (query) => {
      for (const stmt of migration.statements) {
        await query(stmt);
      }
      await query(
        'INSERT INTO wisle_schema_migrations (id, name, checksum, applied_at_ms) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING',
        [migration.id, migration.name, checksum, nowFn()],
      );
    });
    existingById.set(migration.id, checksum);
    applied.push(migration.id);
  }

  return {
    applied,
    skipped,
    total: migrations.length,
  };
}
