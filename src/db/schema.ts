import { index, integer, primaryKey, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core';

export const users = sqliteTable(
  'users',
  {
    id: text('id').primaryKey(),
    username: text('username').notNull(),
    email: text('email').notNull(),
    displayName: text('display_name').notNull(),
    avatarUrl: text('avatar_url'),
    passwordHash: text('password_hash'),
    authProvider: text('auth_provider').notNull(), // 'password' | 'github' | 'oauth'
    externalSubject: text('external_subject'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    uniqueIndex('users_username_uq').on(t.username),
    uniqueIndex('users_email_uq').on(t.email),
    uniqueIndex('users_provider_subject_uq').on(t.authProvider, t.externalSubject),
  ],
);

export const spaces = sqliteTable('spaces', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  kind: text('kind').notNull(), // 'personal' | 'team'
  ownerUserId: text('owner_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  maxMembers: integer('max_members').notNull().default(10),
  blockServerFallback: integer('block_server_fallback', { mode: 'boolean' }).notNull().default(false),
  sandboxMachineSize: text('sandbox_machine_size'),
  createdAtMs: integer('created_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const spaceMembers = sqliteTable(
  'space_members',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').notNull(), // 'owner' | 'admin' | 'member' | 'viewer'
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('space_members_space_user_uq').on(t.spaceId, t.userId)],
);

export const authPkceCodes = sqliteTable('auth_pkce_codes', {
  code: text('code').primaryKey(),
  clientId: text('client_id').notNull(),
  userId: text('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  redirectUri: text('redirect_uri').notNull(),
  codeChallenge: text('code_challenge').notNull(),
  codeChallengeMethod: text('code_challenge_method').notNull(), // 'S256'
  scope: text('scope').notNull(),
  state: text('state').notNull(),
  authMethod: text('auth_method').notNull().default('password'),
  authProviderId: text('auth_provider_id'),
  authExternalSubject: text('auth_external_subject'),
  authVerifiedEmail: text('auth_verified_email'),
  expiresAtMs: integer('expires_at_ms').notNull(),
  consumedAtMs: integer('consumed_at_ms'),
  createdAtMs: integer('created_at_ms').notNull(),
});

export const authSessions = sqliteTable(
  'auth_sessions',
  {
    id: text('id').primaryKey(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    familyId: text('family_id').notNull(),
    refreshTokenHash: text('refresh_token_hash').notNull(),
    authMethod: text('auth_method').notNull().default('password'),
    authProviderId: text('auth_provider_id'),
    authExternalSubject: text('auth_external_subject'),
    authVerifiedEmail: text('auth_verified_email'),
    expiresAtMs: integer('expires_at_ms').notNull(),
    revokedAtMs: integer('revoked_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('auth_sessions_refresh_hash_uq').on(t.refreshTokenHash)],
);

export const authRefreshRotations = sqliteTable(
  'auth_refresh_rotations',
  {
    oldSessionId: text('old_session_id')
      .primaryKey()
      .references(() => authSessions.id, { onDelete: 'cascade' }),
    familyId: text('family_id').notNull(),
    idempotencyKeyHash: text('idempotency_key_hash').notNull(),
    newSessionId: text('new_session_id')
      .notNull()
      .references(() => authSessions.id, { onDelete: 'cascade' }),
    encryptedResultJson: text('encrypted_result_json').notNull(),
    expiresAtMs: integer('expires_at_ms').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('auth_refresh_rotations_expires_idx').on(t.expiresAtMs),
    index('auth_refresh_rotations_family_idx').on(t.familyId),
  ],
);

export const credentials = sqliteTable('credentials', {
  id: text('id').primaryKey(),
  scope: text('scope').notNull(), // 'personal' | 'space'
  ownerUserId: text('owner_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  spaceId: text('space_id').references(() => spaces.id, { onDelete: 'cascade' }),
  provider: text('provider').notNull(),
  modelPattern: text('model_pattern').notNull().default('*'),
  authKind: text('auth_kind').notNull(), // 'api_key' | 'oauth'
  label: text('label').notNull(),
  maskedPreview: text('masked_preview').notNull(),
  ciphertext: text('ciphertext').notNull(),
  iv: text('iv').notNull(),
  authTag: text('auth_tag').notNull(),
  status: text('status').notNull().default('active'), // 'active' | 'reauth_required'
  expiresAtMs: integer('expires_at_ms'),
  refreshVersion: integer('refresh_version').notNull().default(1),
  refreshLeaseOwner: text('refresh_lease_owner'),
  refreshLeaseUntilMs: integer('refresh_lease_until_ms'),
  createdAtMs: integer('created_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const devices = sqliteTable('devices', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  ownerUserId: text('owner_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  platform: text('platform').notNull(),
  arch: text('arch').notNull(),
  clientVersion: text('client_version').notNull(),
  protocolVersion: text('protocol_version').notNull(),
  secretHash: text('secret_hash').notNull(),
  capabilitiesJson: text('capabilities_json').notNull(),
  trustMode: text('trust_mode').notNull().default('enforce'),
  sealIntact: integer('seal_intact', { mode: 'boolean' }).notNull().default(true),
  lastSeenAtMs: integer('last_seen_at_ms'),
  revokedAtMs: integer('revoked_at_ms'),
  tombstoneReason: text('tombstone_reason'),
  createdAtMs: integer('created_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const spaceRuntimes = sqliteTable('space_runtimes', {
  spaceId: text('space_id')
    .primaryKey()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  executionMode: text('execution_mode').notNull(), // 'self_hosted_process' | 'cloud_sandbox'
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  actorUserId: text('actor_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  state: text('state').notNull(), // 'stopped' | 'starting' | 'running' | 'sleeping' | 'error'
  runnerId: text('runner_id').notNull(),
  targetDeviceId: text('target_device_id'),
  configJson: text('config_json').notNull(),
  lastActiveAtMs: integer('last_active_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const handoffSnapshots = sqliteTable('handoff_snapshots', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  createdByUserId: text('created_by_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  logicalRepoKey: text('logical_repo_key').notNull(),
  branch: text('branch').notNull(),
  baseCommitSha: text('base_commit_sha').notNull(),
  bundleSha256: text('bundle_sha256').notNull(),
  patchPayload: text('patch_payload').notNull(),
  untrackedFilesJson: text('untracked_files_json').notNull(),
  byteSize: integer('byte_size').notNull(),
  status: text('status').notNull().default('staged'), // 'staged' | 'restored' | 'released'
  createdAtMs: integer('created_at_ms').notNull(),
  expiresAtMs: integer('expires_at_ms').notNull(),
});

export const spaceSessions = sqliteTable('space_sessions', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  actorUserId: text('actor_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  title: text('title').notNull(),
  workspaceId: text('workspace_id'),
  logicalRepoKey: text('logical_repo_key'),
  branch: text('branch'),
  archived: integer('archived', { mode: 'boolean' }).notNull().default(false),
  running: integer('running', { mode: 'boolean' }).notNull().default(false),
  createdAtMs: integer('created_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const spaceSessionEvents = sqliteTable(
  'space_session_events',
  {
    id: text('id').primaryKey(),
    sessionId: text('session_id')
      .notNull()
      .references(() => spaceSessions.id, { onDelete: 'cascade' }),
    seq: integer('seq').notNull(),
    type: text('type').notNull(),
    dataJson: text('data_json').notNull(),
    surfaceOpJson: text('surface_op_json'),
    ignorable: integer('ignorable', { mode: 'boolean' }).notNull().default(false),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('session_events_session_seq_uq').on(t.sessionId, t.seq)],
);

export const confirmationRequests = sqliteTable('confirmation_requests', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  sessionId: text('session_id')
    .notNull()
    .references(() => spaceSessions.id, { onDelete: 'cascade' }),
  botId: text('bot_id'),
  kind: text('kind').notNull(), // 'tool_approval' | 'needs_you_ask' | 'plan_approval'
  permissionTier: text('permission_tier').notNull(), // 'read-only' | 'run' | 'computer-use'
  toolName: text('tool_name').notNull(),
  callId: text('call_id'),
  targetDeviceId: text('target_device_id'),
  actorUserId: text('actor_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  title: text('title').notNull(),
  reason: text('reason').notNull(),
  targetSummaryJson: text('target_summary_json').notNull(),
  status: text('status').notNull().default('pending'), // 'pending' | 'allowed-once' | 'rejected' | 'cancelled' | 'unavailable' | 'snoozed'
  decidedByUserId: text('decided_by_user_id'),
  decidedVia: text('decided_via'),
  decidedAtMs: integer('decided_at_ms'),
  createdAtMs: integer('created_at_ms').notNull(),
  expiresAtMs: integer('expires_at_ms').notNull(),
});

export const standingGrants = sqliteTable('standing_grants', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  issuedByUserId: text('issued_by_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  botId: text('bot_id').notNull(),
  deviceId: text('device_id'),
  logicalRepoKey: text('logical_repo_key'),
  allowedTier: text('allowed_tier').notNull(), // 'read-only' | 'run'
  toolAllowlistJson: text('tool_allowlist_json').notNull(),
  pathPrefixesJson: text('path_prefixes_json').notNull(),
  commandPrefixesJson: text('command_prefixes_json').notNull(),
  localAttestation: text('local_attestation'),
  createdAtMs: integer('created_at_ms').notNull(),
  expiresAtMs: integer('expires_at_ms').notNull(),
  revokedAtMs: integer('revoked_at_ms'),
});

export const handoffPacks = sqliteTable('handoff_packs', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  createdByUserId: text('created_by_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  sha256: text('sha256').notNull(),
  byteSize: integer('byte_size').notNull(),
  storagePath: text('storage_path').notNull(),
  createdAtMs: integer('created_at_ms').notNull(),
  expiresAtMs: integer('expires_at_ms').notNull(),
});

export const mcpOAuthStates = sqliteTable('mcp_oauth_states', {
  state: text('state').primaryKey(),
  userId: text('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  spaceId: text('space_id').references(() => spaces.id, { onDelete: 'cascade' }),
  scope: text('scope').notNull(), // 'personal' | 'space'
  provider: text('provider').notNull(),
  serverUrl: text('server_url').notNull(),
  label: text('label').notNull(),
  authorizationEndpoint: text('authorization_endpoint').notNull(),
  tokenEndpoint: text('token_endpoint').notNull(),
  clientId: text('client_id').notNull(),
  redirectUri: text('redirect_uri').notNull(),
  scopesJson: text('scopes_json').notNull(),
  credentialId: text('credential_id'),
  returnUrl: text('return_url'),
  secretCiphertext: text('secret_ciphertext').notNull(),
  secretIv: text('secret_iv').notNull(),
  secretAuthTag: text('secret_auth_tag').notNull(),
  expiresAtMs: integer('expires_at_ms').notNull(),
  consumedAtMs: integer('consumed_at_ms'),
  createdAtMs: integer('created_at_ms').notNull(),
});

export const externalIdentities = sqliteTable(
  'external_identities',
  {
    id: text('id').primaryKey(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    providerId: text('provider_id').notNull(),
    externalSubject: text('external_subject').notNull(),
    email: text('email'),
    emailVerified: integer('email_verified', { mode: 'boolean' }).notNull().default(false),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [uniqueIndex('external_identities_provider_subject_uq').on(t.providerId, t.externalSubject)],
);

export const externalOAuthStates = sqliteTable('external_oauth_states', {
  state: text('state').primaryKey(),
  providerId: text('provider_id').notNull(),
  nonce: text('nonce').notNull(),
  codeVerifier: text('code_verifier').notNull(),
  redirectUri: text('redirect_uri').notNull(),
  desktopClientId: text('desktop_client_id'),
  desktopRedirectUri: text('desktop_redirect_uri'),
  desktopCodeChallenge: text('desktop_code_challenge'),
  desktopCodeChallengeMethod: text('desktop_code_challenge_method'),
  desktopState: text('desktop_state'),
  desktopScope: text('desktop_scope'),
  expiresAtMs: integer('expires_at_ms').notNull(),
  consumedAtMs: integer('consumed_at_ms'),
  createdAtMs: integer('created_at_ms').notNull(),
});

export const billingAccounts = sqliteTable(
  'billing_accounts',
  {
    id: text('id').primaryKey(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    currency: text('currency').notNull().default('USD'),
    balanceCents: integer('balance_cents').notNull().default(0),
    quotaLimitCents: integer('quota_limit_cents'),
    usedThisPeriodCents: integer('used_this_period_cents').notNull().default(0),
    status: text('status').notNull().default('active'), // 'active' | 'suspended' | 'exhausted'
    periodStartMs: integer('period_start_ms').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [uniqueIndex('billing_accounts_owner_uq').on(t.ownerUserId)],
);

export const billingLedger = sqliteTable(
  'billing_ledger',
  {
    id: text('id').primaryKey(),
    accountId: text('account_id')
      .notNull()
      .references(() => billingAccounts.id, { onDelete: 'cascade' }),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    actorType: text('actor_type').notNull().default('user'), // 'user' | 'admin_token' | 'system'
    spaceId: text('space_id').references(() => spaces.id, { onDelete: 'set null' }),
    kind: text('kind').notNull(), // 'topup' | 'usage' | 'adjustment' | 'refund'
    amountCents: integer('amount_cents').notNull(),
    balanceAfterCents: integer('balance_after_cents').notNull(),
    currency: text('currency').notNull().default('USD'),
    idempotencyKey: text('idempotency_key'),
    description: text('description').notNull().default(''),
    metadataJson: text('metadata_json').notNull().default('{}'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('billing_ledger_account_idem_uq').on(t.accountId, t.idempotencyKey)],
);

export const usageRecords = sqliteTable(
  'usage_records',
  {
    id: text('id').primaryKey(),
    accountId: text('account_id')
      .notNull()
      .references(() => billingAccounts.id, { onDelete: 'cascade' }),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    actorType: text('actor_type').notNull().default('user'), // 'user' | 'admin_token' | 'system'
    spaceId: text('space_id').references(() => spaces.id, { onDelete: 'set null' }),
    sessionId: text('session_id'),
    ledgerId: text('ledger_id').references(() => billingLedger.id, { onDelete: 'set null' }),
    kind: text('kind').notNull(), // 'llm_tokens' | 'sandbox_time' | 'mixed' | 'custom'
    provider: text('provider'),
    model: text('model'),
    inputTokens: integer('input_tokens').notNull().default(0),
    outputTokens: integer('output_tokens').notNull().default(0),
    sandboxSeconds: integer('sandbox_seconds').notNull().default(0),
    costCents: integer('cost_cents').notNull(),
    sliceEndedAtMs: integer('slice_ended_at_ms'),
    idempotencyKey: text('idempotency_key'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('usage_records_account_idem_uq').on(t.accountId, t.idempotencyKey)],
);

export const sessionBundles = sqliteTable('session_bundles', {
  id: text('id').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  sessionId: text('session_id').notNull(),
  actorUserId: text('actor_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  bundleVersion: text('bundle_version').notNull().default('1.0'),
  bundleSha256: text('bundle_sha256').notNull(),
  manifestJson: text('manifest_json').notNull(),
  eventsGzipBase64: text('events_gzip_base64').notNull(),
  attachmentsJson: text('attachments_json').notNull().default('[]'),
  byteSize: integer('byte_size').notNull(),
  createdAtMs: integer('created_at_ms').notNull(),
});

export const subscriptions = sqliteTable(
  'subscriptions',
  {
    id: text('id').primaryKey(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    planId: text('plan_id').notNull().default('free'), // 'free' | 'pro' | 'max'
    status: text('status').notNull().default('active'), // 'active' | 'expired' | 'cancelled'
    billingCycle: text('billing_cycle').notNull().default('none'), // 'none' | 'monthly' | 'annual' | 'custom'
    source: text('source').notNull().default('default'), // 'default' | 'redeem_code' | 'admin_grant' | 'stripe' | 'alipay' | 'wechat'
    includedComputeMinutes: integer('included_compute_minutes').notNull().default(0),
    usedComputeMinutes: integer('used_compute_minutes').notNull().default(0),
    overageMinutesInPeriod: integer('overage_minutes_in_period').notNull().default(0),
    overageBilledCentsInPeriod: integer('overage_billed_cents_in_period').notNull().default(0),
    currentPeriodStartMs: integer('current_period_start_ms').notNull(),
    currentPeriodEndMs: integer('current_period_end_ms'),
    externalOrderId: text('external_order_id'),
    note: text('note'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [uniqueIndex('subscriptions_owner_uq').on(t.ownerUserId)],
);

export const redemptionCodes = sqliteTable(
  'redemption_codes',
  {
    id: text('id').primaryKey(),
    codeHash: text('code_hash').notNull(),
    codeHint: text('code_hint').notNull().default(''),
    planId: text('plan_id').notNull(), // 'pro' | 'max'
    durationDays: integer('duration_days').notNull().default(30),
    maxRedemptions: integer('max_redemptions').notNull().default(1),
    redeemedCount: integer('redeemed_count').notNull().default(0),
    disabled: integer('disabled', { mode: 'boolean' }).notNull().default(false),
    expiresAtMs: integer('expires_at_ms'),
    note: text('note'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [uniqueIndex('redemption_codes_hash_uq').on(t.codeHash)],
);

export const subscriptionRedemptions = sqliteTable(
  'subscription_redemptions',
  {
    id: text('id').primaryKey(),
    codeId: text('code_id')
      .notNull()
      .references(() => redemptionCodes.id, { onDelete: 'cascade' }),
    codeHash: text('code_hash').notNull(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    subscriptionId: text('subscription_id')
      .notNull()
      .references(() => subscriptions.id, { onDelete: 'cascade' }),
    planId: text('plan_id').notNull(),
    durationDays: integer('duration_days').notNull(),
    grantedMinutes: integer('granted_minutes').notNull(),
    action: text('action').notNull(), // 'activate' | 'extend' | 'upgrade'
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('subscription_redemptions_code_user_uq').on(t.codeId, t.userId)],
);

export const spaceAttachmentBlobs = sqliteTable(
  'space_attachment_blobs',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    sha256: text('sha256').notNull(),
    executionOwnerId: text('execution_owner_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    byteSize: integer('byte_size').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [primaryKey({ columns: [t.spaceId, t.sha256] })],
);

export const pendingSandboxSettlements = sqliteTable('pending_sandbox_settlements', {
  idempotencyKey: text('idempotency_key').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  runnerId: text('runner_id').notNull(),
  executionOwnerId: text('execution_owner_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  actorUserId: text('actor_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  machineSize: text('machine_size').notNull(),
  startedAtMs: integer('started_at_ms').notNull(),
  endedAtMs: integer('ended_at_ms').notNull(),
  durationSeconds: integer('duration_seconds').notNull(),
  reason: text('reason').notNull(),
  billingRunId: text('billing_run_id').notNull(),
  sliceSeq: integer('slice_seq').notNull(),
  entitlementPeriodStartMs: integer('entitlement_period_start_ms'),
  attempts: integer('attempts').notNull().default(0),
  lastError: text('last_error'),
  createdAtMs: integer('created_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const subscriptionPeriods = sqliteTable(
  'subscription_periods',
  {
    id: text('id').primaryKey(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    subscriptionId: text('subscription_id')
      .notNull()
      .references(() => subscriptions.id, { onDelete: 'cascade' }),
    planId: text('plan_id').notNull(),
    includedComputeMinutes: integer('included_compute_minutes').notNull(),
    usedComputeMinutes: integer('used_compute_minutes').notNull(),
    overageMinutes: integer('overage_minutes').notNull().default(0),
    overageBilledCents: integer('overage_billed_cents').notNull().default(0),
    periodStartMs: integer('period_start_ms').notNull(),
    periodEndMs: integer('period_end_ms').notNull(),
    archivedAtMs: integer('archived_at_ms').notNull(),
  },
  (t) => [index('subscription_periods_owner_start_idx').on(t.ownerUserId, t.periodStartMs)],
);

export const adminAuditLogs = sqliteTable(
  'admin_audit_logs',
  {
    id: text('id').primaryKey(),
    actorType: text('actor_type').notNull(),
    actorUserId: text('actor_user_id').references(() => users.id, { onDelete: 'set null' }),
    actorLabel: text('actor_label').notNull(),
    action: text('action').notNull(),
    targetType: text('target_type').notNull(),
    targetId: text('target_id'),
    summary: text('summary').notNull().default(''),
    payloadJson: text('payload_json').notNull().default('{}'),
    requestId: text('request_id'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('admin_audit_logs_created_idx').on(t.createdAtMs),
    index('admin_audit_logs_action_idx').on(t.action, t.createdAtMs),
    index('admin_audit_logs_target_idx').on(t.targetType, t.targetId),
  ],
);

export const siteConfigRevisions = sqliteTable(
  'site_config_revisions',
  {
    id: text('id').primaryKey(),
    configKey: text('config_key').notNull().default('official_site'),
    version: integer('version').notNull(),
    payloadJson: text('payload_json').notNull(),
    updatedByUserId: text('updated_by_user_id').references(() => users.id, { onDelete: 'set null' }),
    updatedByLabel: text('updated_by_label').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [uniqueIndex('site_config_revisions_key_ver_uq').on(t.configKey, t.version)],
);

export const adminExternalOperations = sqliteTable(
  'admin_external_operations',
  {
    id: text('id').primaryKey(),
    operationType: text('operation_type').notNull(),
    targetType: text('target_type').notNull(),
    targetId: text('target_id').notNull(),
    actorType: text('actor_type').notNull(),
    actorUserId: text('actor_user_id').references(() => users.id, { onDelete: 'set null' }),
    actorLabel: text('actor_label').notNull(),
    requestId: text('request_id'),
    reason: text('reason').notNull().default(''),
    status: text('status').notNull(),
    resultJson: text('result_json'),
    errorCode: text('error_code'),
    errorMessage: text('error_message'),
    auditFinalizedAtMs: integer('audit_finalized_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    index('admin_external_operations_pending_idx').on(t.auditFinalizedAtMs, t.createdAtMs),
    index('admin_external_operations_target_idx').on(t.operationType, t.targetId),
  ],
);

export const userLinkedServers = sqliteTable(
  'user_linked_servers',
  {
    id: text('id').primaryKey(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    serverOrigin: text('server_origin').notNull(),
    serverId: text('server_id'),
    oidcProviderId: text('oidc_provider_id').notNull().default('wisle'),
    oidcClientId: text('oidc_client_id').notNull(),
    oidcClientSecretHash: text('oidc_client_secret_hash').notNull(),
    redirectUri: text('redirect_uri').notNull(),
    allowAnyWisleUser: integer('allow_any_wisle_user', { mode: 'boolean' }).notNull().default(false),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
    lastUsedAtMs: integer('last_used_at_ms'),
  },
  (t) => [
    uniqueIndex('user_linked_servers_owner_origin_uq').on(t.ownerUserId, t.serverOrigin),
    uniqueIndex('user_linked_servers_client_id_uq').on(t.oidcClientId),
    index('user_linked_servers_owner_idx').on(t.ownerUserId),
  ],
);

export const oidcIdpCodes = sqliteTable(
  'oidc_idp_codes',
  {
    codeHash: text('code_hash').primaryKey(),
    clientId: text('client_id')
      .notNull()
      .references(() => userLinkedServers.oidcClientId, { onDelete: 'cascade' }),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    redirectUri: text('redirect_uri').notNull(),
    scope: text('scope').notNull(),
    nonce: text('nonce').notNull(),
    codeChallenge: text('code_challenge').notNull(),
    codeChallengeMethod: text('code_challenge_method').notNull().default('S256'),
    authMethod: text('auth_method').notNull().default('password'),
    authProviderId: text('auth_provider_id'),
    authExternalSubject: text('auth_external_subject'),
    authVerifiedEmail: text('auth_verified_email'),
    expiresAtMs: integer('expires_at_ms').notNull(),
    consumedAtMs: integer('consumed_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [index('oidc_idp_codes_expires_idx').on(t.expiresAtMs)],
);

export const oidcIdpKeys = sqliteTable(
  'oidc_idp_keys',
  {
    kid: text('kid').primaryKey(),
    alg: text('alg').notNull().default('RS256'),
    publicJwkJson: text('public_jwk_json').notNull(),
    privateJwkEncJson: text('private_jwk_enc_json').notNull(),
    active: integer('active', { mode: 'boolean' }).notNull().default(true),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [index('oidc_idp_keys_active_created_idx').on(t.active, t.createdAtMs)],
);

export const oidcIdpExternalStates = sqliteTable('oidc_idp_external_states', {
  externalState: text('external_state')
    .primaryKey()
    .references(() => externalOAuthStates.state, { onDelete: 'cascade' }),
  // Deliberately omit ON DELETE CASCADE on oidc_client_id so deleting a linked server mid-flight fails closed.
  oidcClientId: text('oidc_client_id').notNull(),
  oidcRedirectUri: text('oidc_redirect_uri').notNull(),
  oidcScope: text('oidc_scope').notNull(),
  oidcState: text('oidc_state').notNull(),
  oidcNonce: text('oidc_nonce').notNull(),
  oidcCodeChallenge: text('oidc_code_challenge').notNull(),
  oidcCodeChallengeMethod: text('oidc_code_challenge_method').notNull().default('S256'),
  createdAtMs: integer('created_at_ms').notNull(),
});
