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
    tenantId: text('tenant_id'),
    authEpoch: integer('auth_epoch').notNull().default(1),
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
  tenantId: text('tenant_id'),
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
  envKeysJson: text('env_keys_json').notNull().default('[]'),
  dekWrapped: text('dek_wrapped'),
  dekIv: text('dek_iv'),
  dekAuthTag: text('dek_auth_tag'),
  keyVersion: integer('key_version').notNull().default(1),
  status: text('status').notNull().default('active'), // 'active' | 'reauth_required'
  expiresAtMs: integer('expires_at_ms'),
  refreshVersion: integer('refresh_version').notNull().default(1),
  refreshLeaseOwner: text('refresh_lease_owner'),
  refreshLeaseUntilMs: integer('refresh_lease_until_ms'),
  createdAtMs: integer('created_at_ms').notNull(),
  updatedAtMs: integer('updated_at_ms').notNull(),
});

export const devices = sqliteTable(
  'devices',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    machineId: text('machine_id'),
    cloudShareEnabled: integer('cloud_share_enabled', { mode: 'boolean' }).notNull().default(false),
    shareCapabilitiesJson: text('share_capabilities_json')
      .notNull()
      .default('["conversations","workspaces","bots","streams"]'),
    hostname: text('hostname'),
    alias: text('alias'),
    platform: text('platform').notNull(),
    arch: text('arch').notNull(),
    clientVersion: text('client_version').notNull(),
    protocolVersion: text('protocol_version').notNull(),
    secretHash: text('secret_hash').notNull(),
    ed25519PublicKey: text('ed25519_public_key'),
    keyFingerprint: text('key_fingerprint'),
    capabilitiesJson: text('capabilities_json').notNull(),
    trustMode: text('trust_mode').notNull().default('enforce'),
    sealIntact: integer('seal_intact', { mode: 'boolean' }).notNull().default(true),
    lastSeenAtMs: integer('last_seen_at_ms'),
    revokedAtMs: integer('revoked_at_ms'),
    tombstoneReason: text('tombstone_reason'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [index('devices_owner_machine_idx').on(t.ownerUserId, t.machineId)],
);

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
  ownerTag: text('owner_tag'),
  botId: text('bot_id'),
  logicalChatId: text('logical_chat_id'),
  generation: integer('generation').notNull().default(1),
  visibilityState: text('visibility_state').notNull().default('active'), // 'staging' | 'active' | 'retired'
  activeHostKind: text('active_host_kind'),
  activeHostId: text('active_host_id'),
  targetInstanceId: text('target_instance_id'),
  leaseEpoch: integer('lease_epoch').notNull().default(1),
  currentRootDigest: text('current_root_digest'),
  targetCwd: text('target_cwd'),
  isScratch: integer('is_scratch', { mode: 'boolean' }).notNull().default(false),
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
    sourceEventSeqsJson: text('source_event_seqs_json'),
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
  actionDigest: text('action_digest'),
  leaseEpoch: integer('lease_epoch'),
  consumedAtMs: integer('consumed_at_ms'),
  consumedByHost: text('consumed_by_host'),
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

export const executionSwitches = sqliteTable(
  'execution_switches',
  {
    operationId: text('operation_id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    resourceKind: text('resource_kind').notNull(), // 'session' | 'bot'
    resourceId: text('resource_id').notNull(),
    requestDigest: text('request_digest').notNull(),
    sourceHostJson: text('source_host_json').notNull(),
    sourceEpoch: integer('source_epoch').notNull(),
    targetHostJson: text('target_host_json').notNull(),
    targetInstanceId: text('target_instance_id'),
    preallocatedTargetIdsJson: text('preallocated_target_ids_json').notNull(),
    rootDigest: text('root_digest'),
    watermarksJson: text('watermarks_json'),
    state: text('state').notNull(), // 'REQUESTED' | 'FREEZING' | 'SEALED' | 'PREPARED' | 'COMMITTED' | 'ABORTED'
    verifiedReceiptJson: text('verified_receipt_json'),
    activationStatus: text('activation_status'), // 'not-required' | 'activated' | 'pending'
    botStateStatus: text('bot_state_status'), // 'not-required' | 'activated' | 'pending'
    activatedAtMs: integer('activated_at_ms'),
    serverEpoch: integer('server_epoch'),
    errorCode: text('error_code'),
    errorMessage: text('error_message'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    index('execution_switches_space_resource_idx').on(t.spaceId, t.resourceKind, t.resourceId),
    index('execution_switches_space_state_idx').on(t.spaceId, t.state, t.updatedAtMs),
  ],
);

// Native sessions may be created by the running harness before the control
// plane has mirrored them. Fence the exact native id even in that case.
export const sessionTransferFences = sqliteTable(
  'session_transfer_fences',
  {
    spaceId: text('space_id').notNull().references(() => spaces.id, { onDelete: 'cascade' }),
    sessionId: text('session_id').notNull(),
    operationId: text('operation_id').notNull().unique()
      .references(() => executionSwitches.operationId, { onDelete: 'cascade' }),
  },
  (t) => [primaryKey({ columns: [t.spaceId, t.sessionId] })],
);

export const botPlacements = sqliteTable(
  'bot_placements',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    folder: text('folder').notNull(),
    name: text('name').notNull(),
    activeHostKind: text('active_host_kind').notNull().default('local'), // 'local' | 'cloud-sandbox' | 'cloud-local-target'
    activeHostId: text('active_host_id'),
    targetInstanceId: text('target_instance_id'),
    leaseEpoch: integer('lease_epoch').notNull().default(1),
    leaseExpiresAtMs: integer('lease_expires_at_ms'),
    currentRootDigest: text('current_root_digest'),
    homeLogicalChatId: text('home_logical_chat_id'),
    activeRawSessionId: text('active_raw_session_id'),
    hostState: text('host_state').notNull().default('active'), // 'active' | 'switching' | 'offline' | 'retired'
    autoFailoverEnabled: integer('auto_failover_enabled', { mode: 'boolean' })
      .notNull()
      .default(false),
    snapshotRevision: integer('snapshot_revision').notNull().default(1),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.botId] }),
    index('bot_placements_space_host_idx').on(t.spaceId, t.activeHostKind),
  ],
);

export const botCronSlotClaims = sqliteTable(
  'bot_cron_slot_claims',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    automationId: text('automation_id').notNull(),
    slotAt: text('slot_at').notNull(),
    leaseEpoch: integer('lease_epoch').notNull(),
    hostId: text('host_id'),
    claimedAtMs: integer('claimed_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.botId, t.automationId, t.slotAt] }),
    index('bot_cron_slot_claims_space_bot_idx').on(t.spaceId, t.botId, t.claimedAtMs),
  ],
);

export const botWakeSchedules = sqliteTable(
  'bot_wake_schedules',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    automationId: text('automation_id').notNull(),
    nextRunAtMs: integer('next_run_at_ms').notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    definitionVersion: integer('definition_version').notNull().default(1),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.botId, t.automationId] }),
    index('bot_wake_schedules_due_idx').on(t.spaceId, t.enabled, t.nextRunAtMs),
  ],
);

export const botWorkerReceipts = sqliteTable(
  'bot_worker_receipts',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    dispatchId: text('dispatch_id').notNull(),
    botId: text('bot_id').notNull(),
    leaseEpoch: integer('lease_epoch').notNull(),
    outcome: text('outcome').notNull(),
    resultJson: text('result_json').notNull().default('{}'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.dispatchId] }),
    index('bot_worker_receipts_space_bot_idx').on(t.spaceId, t.botId, t.createdAtMs),
  ],
);

export const botGroupDeliveries = sqliteTable(
  'bot_group_deliveries',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    groupId: text('group_id').notNull(),
    deliveryId: text('delivery_id').notNull(),
    seq: integer('seq').notNull(),
    senderBotId: text('sender_bot_id').notNull(),
    targetBotId: text('target_bot_id').notNull(),
    targetEpoch: integer('target_epoch').notNull(),
    payloadDigest: text('payload_digest').notNull(),
    payloadJson: text('payload_json').notNull(),
    status: text('status').notNull().default('delivered'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.groupId, t.deliveryId] }),
    uniqueIndex('bot_group_deliveries_group_seq_uq').on(t.spaceId, t.groupId, t.seq),
  ],
);

export const botCheckpoints = sqliteTable(
  'bot_checkpoints',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    leaseEpoch: integer('lease_epoch').notNull(),
    rootDigest: text('root_digest').notNull(),
    watermarksJson: text('watermarks_json').notNull().default('{}'),
    replicatedToCloud: integer('replicated_to_cloud', { mode: 'boolean' })
      .notNull()
      .default(false),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('bot_checkpoints_space_bot_created_idx').on(t.spaceId, t.botId, t.createdAtMs),
  ],
);

export const imInboxEvents = sqliteTable(
  'im_inbox_events',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    channel: text('channel').notNull(),
    accountId: text('account_id').notNull(),
    conversationId: text('conversation_id').notNull(),
    eventId: text('event_id').notNull(),
    payloadJson: text('payload_json').notNull(),
    deliveredEpoch: integer('delivered_epoch').notNull(),
    status: text('status').notNull().default('delivered'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    uniqueIndex('im_inbox_events_scope_uq').on(
      t.spaceId,
      t.channel,
      t.accountId,
      t.conversationId,
      t.eventId,
    ),
    index('im_inbox_events_space_bot_idx').on(t.spaceId, t.botId, t.createdAtMs),
  ],
);

export const imOutboundReceipts = sqliteTable(
  'im_outbound_receipts',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    leaseEpoch: integer('lease_epoch').notNull(),
    channel: text('channel').notNull(),
    businessKey: text('business_key').notNull(),
    payloadDigest: text('payload_digest').notNull(),
    status: text('status').notNull(), // 'sent' | 'pending_reconcile' | 'failed' | 'reconciled'
    providerReceiptId: text('provider_receipt_id'),
    errorMessage: text('error_message'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    uniqueIndex('im_outbound_receipts_biz_uq').on(
      t.spaceId,
      t.botId,
      t.channel,
      t.businessKey,
    ),
    index('im_outbound_receipts_status_idx').on(t.spaceId, t.status, t.updatedAtMs),
  ],
);

export const botReconcileConflicts = sqliteTable(
  'bot_reconcile_conflicts',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    botId: text('bot_id').notNull(),
    baseRootDigest: text('base_root_digest'),
    dataType: text('data_type').notNull(),
    status: text('status').notNull().default('open'), // 'open' | 'resolved'
    payloadJson: text('payload_json').notNull(),
    resolutionJson: text('resolution_json'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    index('bot_reconcile_conflicts_space_bot_idx').on(
      t.spaceId,
      t.botId,
      t.status,
      t.createdAtMs,
    ),
  ],
);

export const accountRemoteInvitations = sqliteTable(
  'account_remote_invitations',
  {
    id: text('id').primaryKey(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    deviceId: text('device_id').references(() => devices.id, { onDelete: 'cascade' }),
    targetIdentifier: text('target_identifier'),
    codeHash: text('code_hash').notNull(),
    codeHint: text('code_hint').notNull(),
    note: text('note'),
    grantExpiresInDays: integer('grant_expires_in_days'),
    status: text('status').notNull().default('pending'), // 'pending' | 'accepted' | 'revoked'
    expiresAtMs: integer('expires_at_ms').notNull(),
    acceptedByUserId: text('accepted_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    acceptedAtMs: integer('accepted_at_ms'),
    revokedAtMs: integer('revoked_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    uniqueIndex('account_remote_invitations_code_hash_uq').on(t.codeHash),
    index('account_remote_invitations_owner_idx').on(t.ownerUserId, t.status, t.createdAtMs),
  ],
);

export const accountRemoteGrants = sqliteTable(
  'account_remote_grants',
  {
    id: text('id').primaryKey(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    granteeUserId: text('grantee_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    deviceId: text('device_id').references(() => devices.id, { onDelete: 'cascade' }),
    invitationId: text('invitation_id').references(() => accountRemoteInvitations.id, {
      onDelete: 'set null',
    }),
    note: text('note'),
    expiresAtMs: integer('expires_at_ms'),
    revokedAtMs: integer('revoked_at_ms'),
    revokedReason: text('revoked_reason'),
    lastUsedAtMs: integer('last_used_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    index('account_remote_grants_owner_idx').on(t.ownerUserId, t.revokedAtMs, t.createdAtMs),
    index('account_remote_grants_grantee_idx').on(t.granteeUserId, t.revokedAtMs, t.createdAtMs),
    index('account_remote_grants_device_idx').on(t.deviceId, t.revokedAtMs),
  ],
);

export const accountProfileDomains = sqliteTable(
  'account_profile_domains',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    domain: text('domain').notNull(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    version: integer('version').notNull().default(1),
    etag: text('etag').notNull(),
    schemaVersion: integer('schema_version').notNull().default(1),
    payloadJson: text('payload_json').notNull(),
    byteSize: integer('byte_size').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.domain] }),
    index('account_profile_domains_owner_domain_idx').on(t.ownerUserId, t.domain),
  ],
);

export const spaceDriveArtifacts = sqliteTable(
  'space_drive_artifacts',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    artifactPath: text('artifact_path').notNull(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    sha256: text('sha256').notNull(),
    byteSize: integer('byte_size').notNull(),
    version: integer('version').notNull().default(1),
    etag: text('etag').notNull(),
    contentType: text('content_type').notNull().default('application/octet-stream'),
    storagePath: text('storage_path').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.artifactPath] }),
    index('space_drive_artifacts_owner_space_idx').on(t.ownerUserId, t.spaceId),
  ],
);

export const accountE2eeVaults = sqliteTable(
  'account_e2ee_vaults',
  {
    spaceId: text('space_id')
      .primaryKey()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    version: integer('version').notNull().default(1),
    etag: text('etag').notNull(),
    envelopeJson: text('envelope_json').notNull(),
    byteSize: integer('byte_size').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [uniqueIndex('account_e2ee_vaults_owner_uq').on(t.ownerUserId)],
);

export const credentialUnsealAuditLogs = sqliteTable(
  'credential_unseal_audit_logs',
  {
    id: text('id').primaryKey(),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    deviceId: text('device_id'),
    credentialId: text('credential_id').notNull(),
    spaceId: text('space_id'),
    outcome: text('outcome').notNull(),
    errorCode: text('error_code'),
    ip: text('ip'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('credential_unseal_audit_logs_actor_created_idx').on(t.actorUserId, t.createdAtMs),
    index('credential_unseal_audit_logs_cred_created_idx').on(t.credentialId, t.createdAtMs),
  ],
);

export const deviceCloudShareAuditLogs = sqliteTable(
  'device_cloud_share_audit_logs',
  {
    id: text('id').primaryKey(),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    deviceId: text('device_id').notNull(),
    machineId: text('machine_id'),
    enabled: integer('enabled', { mode: 'boolean' }).notNull(),
    shareCapabilitiesJson: text('share_capabilities_json').notNull().default('[]'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('device_cloud_share_audit_logs_actor_created_idx').on(t.actorUserId, t.createdAtMs),
  ],
);

export const workspaceLocations = sqliteTable(
  'workspace_locations',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    workspaceKey: text('workspace_key').notNull(),
    ownerUserId: text('owner_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    hostId: text('host_id').notNull(),
    generation: integer('generation').notNull().default(1),
    authEpoch: integer('auth_epoch').notNull().default(1),
    metadataJson: text('metadata_json').notNull().default('{}'),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.workspaceKey] }),
    index('workspace_locations_owner_space_idx').on(t.ownerUserId, t.spaceId),
  ],
);

export const workspaceLocationCasOps = sqliteTable('workspace_location_cas_ops', {
  idempotencyKey: text('idempotency_key').primaryKey(),
  spaceId: text('space_id')
    .notNull()
    .references(() => spaces.id, { onDelete: 'cascade' }),
  workspaceKey: text('workspace_key').notNull(),
  ownerUserId: text('owner_user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  requestHash: text('request_hash').notNull(),
  statusCode: integer('status_code').notNull(),
  responseJson: text('response_json').notNull(),
  createdAtMs: integer('created_at_ms').notNull(),
});

export const spaceInvitations = sqliteTable(
  'space_invitations',
  {
    id: text('id').primaryKey(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    inviterUserId: text('inviter_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    codeHash: text('code_hash').notNull(),
    role: text('role').notNull().default('member'),
    maxUses: integer('max_uses').notNull().default(1),
    usedCount: integer('used_count').notNull().default(0),
    expiresAtMs: integer('expires_at_ms').notNull(),
    revokedAtMs: integer('revoked_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    uniqueIndex('space_invitations_code_hash_uq').on(t.codeHash),
    index('space_invitations_space_created_idx').on(t.spaceId, t.createdAtMs),
  ],
);

// Read-only sidebar metadata for native sessions. Placement and visibility
// are still determined by space_sessions, never by the last observed index.
export const spaceSessionCatalog = sqliteTable(
  'space_session_catalog',
  {
    spaceId: text('space_id').notNull().references(() => spaces.id, { onDelete: 'cascade' }),
    sessionId: text('session_id').notNull(),
    title: text('title').notNull(),
    workspaceId: text('workspace_id'),
    cwd: text('cwd'),
    blank: integer('blank', { mode: 'boolean' }).notNull(),
    isScratch: integer('is_scratch', { mode: 'boolean' }).notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [primaryKey({ columns: [t.spaceId, t.sessionId] })],
);

export const spaceSidebarState = sqliteTable('space_sidebar_state', {
  spaceId: text('space_id').primaryKey().references(() => spaces.id, { onDelete: 'cascade' }),
  pinnedIdsJson: text('pinned_ids_json').notNull().default('[]'),
  archivedIdsJson: text('archived_ids_json').notNull().default('[]'),
  scratchCwd: text('scratch_cwd'),
});

export const spaceWorkspaces = sqliteTable(
  'space_workspaces',
  {
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    workspaceId: text('workspace_id').notNull(),
    title: text('title').notNull(),
    path: text('path').notNull(),
    gitRemoteKey: text('git_remote_key'),
    sessionIdsJson: text('session_ids_json').notNull().default('[]'),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.spaceId, t.workspaceId] }),
    index('space_workspaces_space_updated_idx').on(t.spaceId, t.updatedAtMs),
  ],
);

export const dataPlaneTokenJtis = sqliteTable(
  'data_plane_token_jtis',
  {
    jti: text('jti').primaryKey(),
    tenantId: text('tenant_id').notNull(),
    spaceId: text('space_id')
      .notNull()
      .references(() => spaces.id, { onDelete: 'cascade' }),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    audience: text('audience').notNull(),
    endpoint: text('endpoint').notNull(),
    singleUse: integer('single_use', { mode: 'boolean' }).notNull().default(false),
    operationId: text('operation_id'),
    issuedAtMs: integer('issued_at_ms').notNull(),
    expiresAtMs: integer('expires_at_ms').notNull(),
    consumedAtMs: integer('consumed_at_ms'),
    revokedAtMs: integer('revoked_at_ms'),
  },
  (t) => [
    index('data_plane_token_jtis_expires_idx').on(t.expiresAtMs),
    index('data_plane_token_jtis_space_idx').on(t.spaceId, t.tenantId),
  ],
);

export const deviceAuthChallenges = sqliteTable(
  'device_auth_challenges',
  {
    challengeId: text('challenge_id').primaryKey(),
    deviceId: text('device_id')
      .notNull()
      .references(() => devices.id, { onDelete: 'cascade' }),
    nonce: text('nonce').notNull(),
    expiresAtMs: integer('expires_at_ms').notNull(),
    consumedAtMs: integer('consumed_at_ms'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('device_auth_challenges_device_idx').on(t.deviceId, t.expiresAtMs),
  ],
);

export const creditAccounts = sqliteTable(
  'credit_accounts',
  {
    id: text('id').primaryKey(),
    tenantId: text('tenant_id').notNull(),
    accountKind: text('account_kind').notNull(), // 'cycle_grant' | 'prepaid_wallet' | 'escrow_hold' | 'overrun_receivable' | 'grant_issuance' | 'payment_clearing' | 'revenue_settled' | 'expired_forfeit' | 'adjustment'
    cycleId: text('cycle_id'),
    cycleResetAtMs: integer('cycle_reset_at_ms'),
    balanceMilliCredits: integer('balance_milli_credits').notNull().default(0),
    version: integer('version').notNull().default(1),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
  },
  (t) => [
    index('credit_accounts_tenant_kind_idx').on(t.tenantId, t.accountKind),
  ],
);

export const creditJournalEntries = sqliteTable(
  'credit_journal_entries',
  {
    id: text('id').primaryKey(),
    tenantId: text('tenant_id').notNull(),
    spaceId: text('space_id'),
    entryKind: text('entry_kind').notNull(), // 'cycle_grant' | 'prepaid_topup' | 'redeem' | 'hold' | 'settle' | 'refund' | 'overrun' | 'expire' | 'adjustment'
    holdId: text('hold_id'),
    idempotencyKey: text('idempotency_key'),
    description: text('description').notNull().default(''),
    metadataJson: text('metadata_json').notNull().default('{}'),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('credit_journal_entries_tenant_created_idx').on(t.tenantId, t.createdAtMs),
    index('credit_journal_entries_hold_idx').on(t.holdId),
  ],
);

export const creditPostings = sqliteTable(
  'credit_postings',
  {
    id: text('id').primaryKey(),
    journalEntryId: text('journal_entry_id')
      .notNull()
      .references(() => creditJournalEntries.id, { onDelete: 'restrict' }),
    accountId: text('account_id')
      .notNull()
      .references(() => creditAccounts.id, { onDelete: 'restrict' }),
    tenantId: text('tenant_id').notNull(),
    amountSigned: integer('amount_signed').notNull(),
    balanceAfter: integer('balance_after').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    index('credit_postings_entry_idx').on(t.journalEntryId),
    index('credit_postings_account_created_idx').on(t.accountId, t.createdAtMs),
    index('credit_postings_tenant_created_idx').on(t.tenantId, t.createdAtMs),
  ],
);

export const creditHolds = sqliteTable(
  'credit_holds',
  {
    id: text('id').primaryKey(),
    tenantId: text('tenant_id').notNull(),
    actorUserId: text('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    spaceId: text('space_id'),
    operationId: text('operation_id'),
    cycleId: text('cycle_id').notNull(),
    cycleResetAtMs: integer('cycle_reset_at_ms').notNull(),
    amountMilliCredits: integer('amount_milli_credits').notNull(),
    settledMilliCredits: integer('settled_milli_credits').notNull().default(0),
    refundedMilliCredits: integer('refunded_milli_credits').notNull().default(0),
    overrunMilliCredits: integer('overrun_milli_credits').notNull().default(0),
    holdSourcesJson: text('hold_sources_json').notNull(),
    status: text('status').notNull().default('HELD'), // 'HELD' | 'SETTLED' | 'REFUNDED' | 'EXPIRED'
    version: integer('version').notNull().default(1),
    refundReceiptId: text('refund_receipt_id'),
    reason: text('reason'),
    expiresAtMs: integer('expires_at_ms').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
    updatedAtMs: integer('updated_at_ms').notNull(),
    finalizedAtMs: integer('finalized_at_ms'),
  },
  (t) => [
    index('credit_holds_tenant_status_idx').on(t.tenantId, t.status, t.createdAtMs),
    index('credit_holds_expiry_idx').on(t.status, t.expiresAtMs),
  ],
);

export const creditIdempotencyKeys = sqliteTable(
  'credit_idempotency_keys',
  {
    scope: text('scope').notNull(),
    tenantId: text('tenant_id').notNull(),
    idempotencyKey: text('idempotency_key').notNull(),
    requestHash: text('request_hash').notNull(),
    statusCode: integer('status_code').notNull(),
    responseJson: text('response_json').notNull(),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.scope, t.tenantId, t.idempotencyKey] }),
  ],
);

export const creditRedemptionCodes = sqliteTable(
  'credit_redemption_codes',
  {
    id: text('id').primaryKey(),
    codeHash: text('code_hash').notNull(),
    codeHint: text('code_hint').notNull(),
    amountMilliCredits: integer('amount_milli_credits').notNull(),
    bucketKind: text('bucket_kind').notNull().default('prepaid_wallet'),
    planId: text('plan_id'),
    redeemedByTenantId: text('redeemed_by_tenant_id'),
    redeemedByUserId: text('redeemed_by_user_id'),
    redeemedAtMs: integer('redeemed_at_ms'),
    expiresAtMs: integer('expires_at_ms'),
    disabled: integer('disabled', { mode: 'boolean' }).notNull().default(false),
    createdAtMs: integer('created_at_ms').notNull(),
  },
  (t) => [
    uniqueIndex('credit_redemption_codes_hash_uq').on(t.codeHash),
  ],
);
