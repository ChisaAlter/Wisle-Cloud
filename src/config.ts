import { randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { z } from 'zod';
import type { SandboxMachineSize } from './modules/billing/plans.js';

// Cold launch includes loading all required controllers and the event gateway.
// A client should allow time for the server to return its readiness verdict.
export const DEFAULT_SANDBOX_HEALTH_TIMEOUT_MS = 45_000;

export type ServerMode = 'official' | 'self-hosted';
export type AuthMethod = 'pkce' | 'password' | 'github' | 'google' | 'oidc';
export type DbDialect = 'sqlite' | 'postgresql';
export type ExternalOAuthProviderKind = 'github' | 'google' | 'oidc';
export type DefaultExecutionMode = 'self_hosted_process' | 'cloud_sandbox';

export interface ExternalOAuthProviderConfig {
  id: string;
  name: string;
  kind: ExternalOAuthProviderKind;
  clientId: string;
  clientSecret?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userInfoEndpoint?: string;
  emailsEndpoint?: string;
  jwksUri?: string;
  issuer?: string;
  scopes?: string[];
}

export interface DefaultModelConfig {
  provider: string;
  model: string;
  reasoning: boolean;
}

export interface WisleCloudConfig {
  serverId: string;
  serverMode: ServerMode;
  displayName: string;
  protocolVersion: '1.0';
  minClientVersion: string;
  host: string;
  port: number;
  dbDialect: DbDialect;
  sqlitePath: string;
  databaseUrl?: string;
  jwtSecret: string;
  jwtIssuer: string;
  accessTokenTtlSec: number;
  refreshTokenTtlSec: number;
  credentialsMasterKey: Buffer;
  authMethods: AuthMethod[];
  githubClientId?: string;
  githubClientSecret?: string;
  googleClientId?: string;
  googleClientSecret?: string;
  externalOAuthProviders: ExternalOAuthProviderConfig[];
  runnerWorkspaceRoot: string;
  runnerCommand?: string;
  runnerEntryPath?: string;
  runnerIdleTimeoutMs: number;
  runnerCrashBackoffMs: number;
  runnerMaxCrashRestarts: number;
  defaultExecutionMode: DefaultExecutionMode;
  dockerBin: string;
  dockerEngineUrl?: string;
  sandboxImage: string;
  sandboxControlUrl: string;
  sandboxContainerPort: number;
  sandboxMemoryLimit: string;
  sandboxCpuLimit: string;
  sandboxPidsLimit: number;
  sandboxUser: string;
  sandboxHealthTimeoutMs: number;
  sandboxHealthIntervalMs: number;
  sandboxWatchIntervalMs: number;
  sandboxBillingTickMs: number;
  sandboxEnforceStorageOpt: boolean;
  mobileWebDistDir?: string;
  handoffStorageRoot: string;
  maxHandoffPackBytes: number;
  defaultHandoffTtlSec: number;
  bundleStorageRoot: string;
  maxBundleBytes: number;
  maxBundleUncompressedBytes: number;
  billingDefaultCurrency: string;
  billingDefaultQuotaLimitCents: number | null;
  billingRequirePositiveBalance: boolean;
  adminApiToken?: string;
  adminEmails: string[];
  adminUserIds: string[];
  adminExternalSubjects: string[];
  siteDir?: string;
  billingEnabled: boolean;
  paidBillingEnabled: boolean;
  cloudSandboxEnabled: boolean;
  subscriptionEnforce: boolean;
  freeCloudSandboxMinutes: number;
  freeCloudSandboxMachineSize: SandboxMachineSize;
  freeCloudSandboxCycleDays: number;
  oidcIdpEnabled: boolean;
  maxProxyBodyBytes: number;
  avatarStorageRoot: string;
  oauthAuthorizePath: string;
  smtpConfigured: boolean;
  publicOrigin?: string;
  trustProxyHeaders: boolean;
  mcpOAuthAllowedOrigins: string[];
  oauthAllowPrivateEndpoints: boolean;
  oauthAllowedPrivateHosts: string[];
  defaultModels: DefaultModelConfig[];
  cloudSharingEnabled: boolean;
  driveStorageRoot: string;
  maxDriveArtifactBytes: number;
  wakeSchedulerIntervalMs: number;
  authGcIntervalMs: number;
  wsRelayMaxPayloadBytes: number;
  wsPreAuthMaxBytes: number;
  maxInFlightRpcsPerDevice: number;
  maxGlobalInFlightRpcs: number;
  creditsDefaultCycleGrantMilliCredits: number;
  creditsCycleDurationMs: number;
  creditsHoldTtlMs: number;
  creditsCycleRefundGraceMs: number;
  coldExportMaxRequestsPerWindow: number;
  coldExportWindowMs: number;
  dataPlaneTokenMaxTtlSec: number;
  rateLimitEnabled: boolean;
  rateLimitMaxEntries: number;
}

export interface ConfigOverrides {
  serverId?: string;
  serverMode?: ServerMode;
  displayName?: string;
  minClientVersion?: string;
  host?: string;
  port?: number;
  dbDialect?: DbDialect;
  sqlitePath?: string;
  databaseUrl?: string;
  jwtSecret?: string;
  jwtIssuer?: string;
  accessTokenTtlSec?: number;
  refreshTokenTtlSec?: number;
  credentialsMasterKey?: string | Buffer;
  authMethods?: AuthMethod[];
  githubClientId?: string;
  githubClientSecret?: string;
  googleClientId?: string;
  googleClientSecret?: string;
  externalOAuthProviders?: ExternalOAuthProviderConfig[];
  runnerWorkspaceRoot?: string;
  runnerCommand?: string;
  runnerEntryPath?: string;
  runnerIdleTimeoutMs?: number;
  runnerCrashBackoffMs?: number;
  runnerMaxCrashRestarts?: number;
  defaultExecutionMode?: DefaultExecutionMode;
  dockerBin?: string;
  dockerEngineUrl?: string;
  sandboxImage?: string;
  sandboxControlUrl?: string;
  sandboxContainerPort?: number;
  sandboxMemoryLimit?: string;
  sandboxCpuLimit?: string;
  sandboxPidsLimit?: number;
  sandboxUser?: string;
  sandboxHealthTimeoutMs?: number;
  sandboxHealthIntervalMs?: number;
  sandboxWatchIntervalMs?: number;
  sandboxBillingTickMs?: number;
  sandboxEnforceStorageOpt?: boolean;
  mobileWebDistDir?: string;
  handoffStorageRoot?: string;
  maxHandoffPackBytes?: number;
  defaultHandoffTtlSec?: number;
  bundleStorageRoot?: string;
  maxBundleBytes?: number;
  maxBundleUncompressedBytes?: number;
  billingDefaultCurrency?: string;
  billingDefaultQuotaLimitCents?: number | null;
  billingRequirePositiveBalance?: boolean;
  adminApiToken?: string;
  adminEmails?: string[];
  adminUserIds?: string[];
  adminExternalSubjects?: string[];
  siteDir?: string;
  billingEnabled?: boolean;
  paidBillingEnabled?: boolean;
  cloudSandboxEnabled?: boolean;
  subscriptionEnforce?: boolean;
  freeCloudSandboxMinutes?: number;
  freeCloudSandboxMachineSize?: SandboxMachineSize;
  freeCloudSandboxCycleDays?: number;
  maxProxyBodyBytes?: number;
  avatarStorageRoot?: string;
  oauthAuthorizePath?: string;
  smtpConfigured?: boolean;
  oidcIdpEnabled?: boolean;
  publicOrigin?: string;
  trustProxyHeaders?: boolean;
  mcpOAuthAllowedOrigins?: string[];
  oauthAllowPrivateEndpoints?: boolean;
  oauthAllowedPrivateHosts?: string[];
  defaultModels?: DefaultModelConfig[];
  cloudSharingEnabled?: boolean;
  driveStorageRoot?: string;
  maxDriveArtifactBytes?: number;
  wakeSchedulerIntervalMs?: number;
  authGcIntervalMs?: number;
  wsRelayMaxPayloadBytes?: number;
  wsPreAuthMaxBytes?: number;
  maxInFlightRpcsPerDevice?: number;
  maxGlobalInFlightRpcs?: number;
  creditsDefaultCycleGrantMilliCredits?: number;
  creditsCycleDurationMs?: number;
  creditsHoldTtlMs?: number;
  creditsCycleRefundGraceMs?: number;
  coldExportMaxRequestsPerWindow?: number;
  coldExportWindowMs?: number;
  dataPlaneTokenMaxTtlSec?: number;
  rateLimitEnabled?: boolean;
  rateLimitMaxEntries?: number;
}

const ExternalOAuthProviderSchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  name: z.string().min(1).max(80),
  kind: z.enum(['github', 'google', 'oidc']),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).optional(),
  authorizationEndpoint: z.string().url().optional(),
  tokenEndpoint: z.string().url().optional(),
  userInfoEndpoint: z.string().url().optional(),
  emailsEndpoint: z.string().url().optional(),
  jwksUri: z.string().url().optional(),
  issuer: z.string().url().optional(),
  scopes: z.array(z.string().min(1)).optional(),
});

const EnvSchema = z.object({
  WISLE_SERVER_ID: z.string().min(1).optional(),
  WISLE_SERVER_MODE: z.enum(['official', 'self-hosted']).optional(),
  WISLE_DEFAULT_EXECUTION_MODE: z.enum(['self_hosted_process', 'cloud_sandbox']).optional(),
  WISLE_DISPLAY_NAME: z.string().min(1).optional(),
  WISLE_MIN_CLIENT_VERSION: z.string().min(1).optional(),
  WISLE_HOST: z.string().min(1).optional(),
  WISLE_PORT: z.coerce.number().int().min(0).max(65535).optional(),
  WISLE_DB_DIALECT: z.enum(['sqlite', 'postgresql']).optional(),
  WISLE_SQLITE_PATH: z.string().min(1).optional(),
  DATABASE_URL: z.string().min(1).optional(),
  WISLE_JWT_SECRET: z.string().min(32).optional(),
  WISLE_JWT_ISSUER: z.string().min(1).optional(),
  WISLE_ACCESS_TOKEN_TTL_SEC: z.coerce.number().int().positive().optional(),
  WISLE_REFRESH_TOKEN_TTL_SEC: z.coerce.number().int().positive().optional(),
  WISLE_CREDENTIALS_MASTER_KEY: z.string().min(1).optional(),
  WISLE_AUTH_METHODS: z.string().optional(),
  GITHUB_CLIENT_ID: z.string().min(1).optional(),
  GITHUB_CLIENT_SECRET: z.string().min(1).optional(),
  GITHUB_AUTHORIZE_URL: z.string().url().optional(),
  GITHUB_TOKEN_URL: z.string().url().optional(),
  GITHUB_USERINFO_URL: z.string().url().optional(),
  GITHUB_EMAILS_URL: z.string().url().optional(),
  GOOGLE_CLIENT_ID: z.string().min(1).optional(),
  GOOGLE_CLIENT_SECRET: z.string().min(1).optional(),
  GOOGLE_AUTHORIZE_URL: z.string().url().optional(),
  GOOGLE_TOKEN_URL: z.string().url().optional(),
  GOOGLE_USERINFO_URL: z.string().url().optional(),
  GOOGLE_JWKS_URI: z.string().url().optional(),
  OIDC_PROVIDER_ID: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/).optional(),
  OIDC_DISPLAY_NAME: z.string().min(1).max(80).optional(),
  OIDC_CLIENT_ID: z.string().min(1).optional(),
  OIDC_CLIENT_SECRET: z.string().min(1).optional(),
  OIDC_ISSUER: z.string().url().optional(),
  OIDC_AUTHORIZATION_ENDPOINT: z.string().url().optional(),
  OIDC_TOKEN_ENDPOINT: z.string().url().optional(),
  OIDC_USERINFO_ENDPOINT: z.string().url().optional(),
  OIDC_JWKS_URI: z.string().url().optional(),
  OIDC_SCOPES: z.string().optional(),
  WISLE_OAUTH_PROVIDERS_JSON: z.string().optional(),
  WISLE_RUNNER_WORKSPACE_ROOT: z.string().min(1).optional(),
  WISLE_RUNNER_COMMAND: z.string().min(1).optional(),
  WISLE_RUNNER_ENTRY_PATH: z.string().min(1).optional(),
  WISLE_RUNNER_IDLE_TIMEOUT_MS: z.coerce.number().int().min(0).optional(),
  WISLE_RUNNER_CRASH_BACKOFF_MS: z.coerce.number().int().min(0).optional(),
  WISLE_RUNNER_MAX_CRASH_RESTARTS: z.coerce.number().int().min(0).optional(),
  WISLE_DOCKER_BIN: z.string().min(1).optional(),
  WISLE_DOCKER_ENGINE_URL: z.string().url().optional(),
  WISLE_SANDBOX_IMAGE: z.string().min(1).optional(),
  WISLE_SANDBOX_CONTROL_URL: z.string().url().optional(),
  WISLE_SANDBOX_CONTAINER_PORT: z.coerce.number().int().min(1).max(65535).optional(),
  WISLE_SANDBOX_MEMORY_LIMIT: z.string().min(1).optional(),
  WISLE_SANDBOX_CPU_LIMIT: z.string().min(1).optional(),
  WISLE_SANDBOX_PIDS_LIMIT: z.coerce.number().int().positive().optional(),
  WISLE_SANDBOX_USER: z.string().min(1).optional(),
  WISLE_SANDBOX_HEALTH_TIMEOUT_MS: z.coerce.number().int().positive().optional(),
  WISLE_SANDBOX_HEALTH_INTERVAL_MS: z.coerce.number().int().positive().optional(),
  WISLE_SANDBOX_WATCH_INTERVAL_MS: z.coerce.number().int().min(0).optional(),
  WISLE_SANDBOX_BILLING_TICK_MS: z.coerce.number().int().min(0).optional(),
  WISLE_SANDBOX_ENFORCE_STORAGE_OPT: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_MOBILE_WEB_DIR: z.string().min(1).optional(),
  WISLE_HANDOFF_STORAGE_ROOT: z.string().min(1).optional(),
  WISLE_MAX_HANDOFF_PACK_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_DEFAULT_HANDOFF_TTL_SEC: z.coerce.number().int().positive().optional(),
  WISLE_BUNDLE_STORAGE_ROOT: z.string().min(1).optional(),
  WISLE_MAX_BUNDLE_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_MAX_BUNDLE_UNCOMPRESSED_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_BILLING_CURRENCY: z.string().min(3).max(10).optional(),
  WISLE_BILLING_DEFAULT_QUOTA_CENTS: z.coerce.number().int().min(0).optional(),
  WISLE_BILLING_REQUIRE_POSITIVE_BALANCE: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_ADMIN_API_TOKEN: z.string().optional(),
  WISLE_ADMIN_EMAILS: z.string().optional(),
  WISLE_ADMIN_USER_IDS: z.string().optional(),
  WISLE_ADMIN_EXTERNAL_SUBJECTS: z.string().optional(),
  WISLE_SITE_DIR: z.string().min(1).optional(),
  WISLE_BILLING_ENABLED: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_PAID_BILLING_ENABLED: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_CLOUD_SANDBOX_ENABLED: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_SUBSCRIPTION_ENFORCE: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_FREE_CLOUD_SANDBOX_MINUTES: z.coerce.number().int().min(0).optional(),
  WISLE_FREE_CLOUD_SANDBOX_MACHINE_SIZE: z.enum(['s_1c2g', 's_2c2g', 'm_2c4g']).optional(),
  WISLE_FREE_CLOUD_SANDBOX_CYCLE_DAYS: z.coerce.number().int().min(1).optional(),
  WISLE_OIDC_IDP_ENABLED: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_MAX_PROXY_BODY_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_AVATAR_STORAGE_ROOT: z.string().min(1).optional(),
  WISLE_OAUTH_AUTHORIZE_PATH: z.string().min(1).optional(),
  WISLE_SMTP_HOST: z.string().min(1).optional(),
  WISLE_SMTP_FROM: z.string().min(1).optional(),
  WISLE_PUBLIC_ORIGIN: z.string().url().optional(),
  WISLE_TRUST_PROXY_HEADERS: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_MCP_OAUTH_ALLOWED_ORIGINS: z.string().optional(),
  WISLE_OAUTH_ALLOW_PRIVATE_ENDPOINTS: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_OAUTH_ALLOWED_PRIVATE_HOSTS: z.string().optional(),
  WISLE_CLOUD_SHARING_ENABLED: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_DRIVE_STORAGE_ROOT: z.string().min(1).optional(),
  WISLE_MAX_DRIVE_ARTIFACT_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_WAKE_SCHEDULER_INTERVAL_MS: z.coerce.number().int().min(0).optional(),
  WISLE_AUTH_GC_INTERVAL_MS: z.coerce.number().int().min(0).optional(),
  WISLE_WS_RELAY_MAX_PAYLOAD_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_WS_PRE_AUTH_MAX_BYTES: z.coerce.number().int().positive().optional(),
  WISLE_MAX_IN_FLIGHT_RPCS_PER_DEVICE: z.coerce.number().int().positive().optional(),
  WISLE_MAX_GLOBAL_IN_FLIGHT_RPCS: z.coerce.number().int().positive().optional(),
  WISLE_RATE_LIMIT_ENABLED: z.enum(['true', 'false', '1', '0']).optional(),
  WISLE_RATE_LIMIT_MAX_ENTRIES: z.coerce.number().int().min(1000).max(1_000_000).optional(),
});

const DEFAULT_MODELS: DefaultModelConfig[] = [
  { provider: 'deepseek-official', model: 'deepseek-flash', reasoning: true },
  { provider: 'deepseek-official', model: 'deepseek-v4-pro', reasoning: true },
  // Existing sessions keep the provider and model recorded before the Harness upgrade.
  { provider: 'deepseek', model: 'deepseek-chat', reasoning: false },
  { provider: 'deepseek', model: 'deepseek-reasoner', reasoning: true },
];

/**
 * Decode a 32-byte AES-256-GCM master key from hex (64 chars) or base64/base64url.
 */
export function parseMasterKey(raw: string | Buffer): Buffer {
  if (Buffer.isBuffer(raw)) {
    if (raw.length !== 32) {
      throw new Error(`CREDENTIALS_MASTER_KEY must be exactly 32 bytes, got ${raw.length}`);
    }
    return Buffer.from(raw);
  }
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  const b64 = Buffer.from(trimmed, 'base64');
  if (b64.length === 32) {
    return b64;
  }
  const utf8 = Buffer.from(trimmed, 'utf8');
  if (utf8.length === 32) {
    return utf8;
  }
  throw new Error('WISLE_CREDENTIALS_MASTER_KEY must be 32 raw bytes, 64 hex chars, or 32-byte base64');
}

function parseAuthMethods(raw: string | undefined, mode: ServerMode): AuthMethod[] {
  if (!raw || !raw.trim()) {
    return mode === 'official' ? ['pkce', 'github'] : ['password', 'pkce'];
  }
  const parsed = raw
    .split(',')
    .map((s) => s.trim())
    .filter(
      (s): s is AuthMethod =>
        s === 'pkce' ||
        s === 'password' ||
        s === 'github' ||
        s === 'google' ||
        s === 'oidc',
    );
  if (parsed.length === 0) {
    throw new Error(
      'WISLE_AUTH_METHODS must contain at least one valid method (pkce, password, github, google, oidc)',
    );
  }
  return Array.from(new Set(parsed));
}

function resolveExternalOAuthProviders(
  overrides: ConfigOverrides,
  parsedEnv: z.infer<typeof EnvSchema>,
): ExternalOAuthProviderConfig[] {
  const byId = new Map<string, ExternalOAuthProviderConfig>();

  if (parsedEnv.WISLE_OAUTH_PROVIDERS_JSON?.trim()) {
    const rawList = JSON.parse(parsedEnv.WISLE_OAUTH_PROVIDERS_JSON) as unknown;
    const list = z.array(ExternalOAuthProviderSchema).parse(rawList);
    for (const item of list) {
      byId.set(item.id, item);
    }
  }

  const githubClientId = overrides.githubClientId ?? parsedEnv.GITHUB_CLIENT_ID;
  const githubClientSecret = overrides.githubClientSecret ?? parsedEnv.GITHUB_CLIENT_SECRET;
  if (githubClientId && !byId.has('github')) {
    byId.set('github', {
      id: 'github',
      name: 'GitHub',
      kind: 'github',
      clientId: githubClientId,
      ...(githubClientSecret ? { clientSecret: githubClientSecret } : {}),
      authorizationEndpoint:
        parsedEnv.GITHUB_AUTHORIZE_URL ?? 'https://github.com/login/oauth/authorize',
      tokenEndpoint:
        parsedEnv.GITHUB_TOKEN_URL ?? 'https://github.com/login/oauth/access_token',
      userInfoEndpoint: parsedEnv.GITHUB_USERINFO_URL ?? 'https://api.github.com/user',
      emailsEndpoint: parsedEnv.GITHUB_EMAILS_URL ?? 'https://api.github.com/user/emails',
      scopes: ['read:user', 'user:email'],
    });
  }

  const googleClientId = overrides.googleClientId ?? parsedEnv.GOOGLE_CLIENT_ID;
  const googleClientSecret = overrides.googleClientSecret ?? parsedEnv.GOOGLE_CLIENT_SECRET;
  if (googleClientId && !byId.has('google')) {
    byId.set('google', {
      id: 'google',
      name: 'Google',
      kind: 'google',
      clientId: googleClientId,
      ...(googleClientSecret ? { clientSecret: googleClientSecret } : {}),
      authorizationEndpoint:
        parsedEnv.GOOGLE_AUTHORIZE_URL ?? 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenEndpoint: parsedEnv.GOOGLE_TOKEN_URL ?? 'https://oauth2.googleapis.com/token',
      userInfoEndpoint:
        parsedEnv.GOOGLE_USERINFO_URL ?? 'https://openidconnect.googleapis.com/v1/userinfo',
      ...(parsedEnv.GOOGLE_JWKS_URI ? { jwksUri: parsedEnv.GOOGLE_JWKS_URI } : {}),
      issuer: 'https://accounts.google.com',
      scopes: ['openid', 'email', 'profile'],
    });
  }

  if (parsedEnv.OIDC_CLIENT_ID) {
    const oidcId = parsedEnv.OIDC_PROVIDER_ID ?? 'oidc';
    if (!byId.has(oidcId)) {
      byId.set(oidcId, {
        id: oidcId,
        name: parsedEnv.OIDC_DISPLAY_NAME ?? 'OIDC SSO',
        kind: 'oidc',
        clientId: parsedEnv.OIDC_CLIENT_ID,
        ...(parsedEnv.OIDC_CLIENT_SECRET ? { clientSecret: parsedEnv.OIDC_CLIENT_SECRET } : {}),
        ...(parsedEnv.OIDC_ISSUER ? { issuer: parsedEnv.OIDC_ISSUER } : {}),
        ...(parsedEnv.OIDC_AUTHORIZATION_ENDPOINT
          ? { authorizationEndpoint: parsedEnv.OIDC_AUTHORIZATION_ENDPOINT }
          : {}),
        ...(parsedEnv.OIDC_TOKEN_ENDPOINT ? { tokenEndpoint: parsedEnv.OIDC_TOKEN_ENDPOINT } : {}),
        ...(parsedEnv.OIDC_USERINFO_ENDPOINT
          ? { userInfoEndpoint: parsedEnv.OIDC_USERINFO_ENDPOINT }
          : {}),
        ...(parsedEnv.OIDC_JWKS_URI ? { jwksUri: parsedEnv.OIDC_JWKS_URI } : {}),
        scopes: parsedEnv.OIDC_SCOPES
          ? parsedEnv.OIDC_SCOPES.split(/[\s,]+/)
              .map((s) => s.trim())
              .filter(Boolean)
          : ['openid', 'email', 'profile'],
      });
    }
  }

  if (overrides.externalOAuthProviders) {
    for (const rawItem of overrides.externalOAuthProviders) {
      const item = ExternalOAuthProviderSchema.parse(rawItem);
      byId.set(item.id, item);
    }
  }

  return Array.from(byId.values());
}

function parseAdminIdentityList(overrideList?: string[], rawCsv?: string): string[] {
  const source = overrideList ?? (rawCsv ? rawCsv.split(',') : []);
  return Array.from(
    new Set(source.map((entry) => entry.trim().toLowerCase()).filter(Boolean)),
  );
}

function parseExactIdList(overrideList?: string[], rawCsv?: string): string[] {
  const source = overrideList ?? (rawCsv ? rawCsv.split(',') : []);
  return Array.from(new Set(source.map((entry) => entry.trim()).filter(Boolean)));
}

function parseAdminExternalSubjects(overrideList?: string[], rawCsv?: string): string[] {
  const source = overrideList ?? (rawCsv ? rawCsv.split(',') : []);
  const out: string[] = [];
  for (const rawEntry of source) {
    const trimmed = rawEntry.trim();
    const sepIdx = trimmed.indexOf(':');
    if (sepIdx <= 0 || sepIdx === trimmed.length - 1) continue;
    const providerId = trimmed.slice(0, sepIdx).trim().toLowerCase();
    const subject = trimmed.slice(sepIdx + 1).trim();
    if (providerId && subject) {
      out.push(`${providerId}:${subject}`);
    }
  }
  return Array.from(new Set(out));
}

/**
 * Build validated server configuration from environment variables and explicit overrides.
 * Enforces separation between JWT signing key and credential vault master key.
 */
export function createConfig(
  overrides: ConfigOverrides = {},
  env: Record<string, string | undefined> = process.env,
): WisleCloudConfig {
  const parsedEnv = EnvSchema.parse(env);

  const serverMode: ServerMode = overrides.serverMode ?? parsedEnv.WISLE_SERVER_MODE ?? 'self-hosted';
  const serverId = overrides.serverId ?? parsedEnv.WISLE_SERVER_ID ?? 'srv_wisle_local';
  const dbDialect: DbDialect = overrides.dbDialect ?? parsedEnv.WISLE_DB_DIALECT ?? 'sqlite';
  const databaseUrl = overrides.databaseUrl ?? parsedEnv.DATABASE_URL;

  if (dbDialect === 'postgresql' && !databaseUrl) {
    throw new Error('DATABASE_URL is required when dbDialect is postgresql');
  }

  const jwtSecret =
    overrides.jwtSecret ??
    parsedEnv.WISLE_JWT_SECRET ??
    randomBytes(32).toString('hex');

  if (jwtSecret.length < 32) {
    throw new Error('jwtSecret must be at least 32 characters');
  }

  const rawMasterKey =
    overrides.credentialsMasterKey ??
    parsedEnv.WISLE_CREDENTIALS_MASTER_KEY ??
    randomBytes(32);

  const credentialsMasterKey = parseMasterKey(rawMasterKey);

  // Enforce physical separation between JWT secret and credential vault master key.
  if (Buffer.from(jwtSecret, 'utf8').equals(credentialsMasterKey) || jwtSecret === credentialsMasterKey.toString('hex')) {
    throw new Error('credentialsMasterKey must be strictly separate from jwtSecret');
  }

  const authMethods =
    overrides.authMethods ?? parseAuthMethods(parsedEnv.WISLE_AUTH_METHODS, serverMode);
  const externalOAuthProviders = resolveExternalOAuthProviders(overrides, parsedEnv);

  const runnerWorkspaceRoot =
    overrides.runnerWorkspaceRoot ?? parsedEnv.WISLE_RUNNER_WORKSPACE_ROOT ?? './data/spaces';
  const handoffStorageRoot =
    overrides.handoffStorageRoot ??
    parsedEnv.WISLE_HANDOFF_STORAGE_ROOT ??
    (overrides.runnerWorkspaceRoot || parsedEnv.WISLE_RUNNER_WORKSPACE_ROOT
      ? join(dirname(resolve(runnerWorkspaceRoot)), 'handoffs')
      : './data/handoffs');
  const bundleStorageRoot =
    overrides.bundleStorageRoot ??
    parsedEnv.WISLE_BUNDLE_STORAGE_ROOT ??
    (overrides.runnerWorkspaceRoot || parsedEnv.WISLE_RUNNER_WORKSPACE_ROOT
      ? join(dirname(resolve(runnerWorkspaceRoot)), 'bundles')
      : './data/bundles');
  const driveStorageRoot =
    overrides.driveStorageRoot ??
    parsedEnv.WISLE_DRIVE_STORAGE_ROOT ??
    (overrides.runnerWorkspaceRoot || parsedEnv.WISLE_RUNNER_WORKSPACE_ROOT
      ? join(dirname(resolve(runnerWorkspaceRoot)), 'drive')
      : './data/drive');
  const cloudSharingEnabled =
    overrides.cloudSharingEnabled !== undefined
      ? overrides.cloudSharingEnabled
      : parsedEnv.WISLE_CLOUD_SHARING_ENABLED !== undefined
        ? parsedEnv.WISLE_CLOUD_SHARING_ENABLED === 'true' ||
          parsedEnv.WISLE_CLOUD_SHARING_ENABLED === '1'
        : true;
  const maxDriveArtifactBytes =
    overrides.maxDriveArtifactBytes ??
    parsedEnv.WISLE_MAX_DRIVE_ARTIFACT_BYTES ??
    25 * 1024 * 1024;
  const wakeSchedulerIntervalMs =
    overrides.wakeSchedulerIntervalMs ?? parsedEnv.WISLE_WAKE_SCHEDULER_INTERVAL_MS ?? 30_000;
  const authGcIntervalMs =
    overrides.authGcIntervalMs ?? parsedEnv.WISLE_AUTH_GC_INTERVAL_MS ?? 300_000;
  const maxHandoffPackBytes =
    overrides.maxHandoffPackBytes ?? parsedEnv.WISLE_MAX_HANDOFF_PACK_BYTES ?? 50 * 1024 * 1024;
  const wsRelayMaxPayloadBytes =
    overrides.wsRelayMaxPayloadBytes ??
    parsedEnv.WISLE_WS_RELAY_MAX_PAYLOAD_BYTES ??
    Math.ceil((maxHandoffPackBytes * 4) / 3) + 1024 * 1024;
  const wsPreAuthMaxBytes =
    overrides.wsPreAuthMaxBytes ?? parsedEnv.WISLE_WS_PRE_AUTH_MAX_BYTES ?? 64 * 1024;
  const maxInFlightRpcsPerDevice =
    overrides.maxInFlightRpcsPerDevice ?? parsedEnv.WISLE_MAX_IN_FLIGHT_RPCS_PER_DEVICE ?? 32;
  const maxGlobalInFlightRpcs =
    overrides.maxGlobalInFlightRpcs ?? parsedEnv.WISLE_MAX_GLOBAL_IN_FLIGHT_RPCS ?? 1024;
  const rateLimitEnabled =
    overrides.rateLimitEnabled !== undefined
      ? overrides.rateLimitEnabled
      : parsedEnv.WISLE_RATE_LIMIT_ENABLED !== undefined
        ? parsedEnv.WISLE_RATE_LIMIT_ENABLED === 'true' ||
          parsedEnv.WISLE_RATE_LIMIT_ENABLED === '1'
        : true;
  const rateLimitMaxEntries =
    overrides.rateLimitMaxEntries !== undefined
      ? Math.max(1, Math.trunc(overrides.rateLimitMaxEntries))
      : (parsedEnv.WISLE_RATE_LIMIT_MAX_ENTRIES ?? 10_000);

  const rawAdminApiToken = overrides.adminApiToken ?? parsedEnv.WISLE_ADMIN_API_TOKEN;
  const adminApiToken = rawAdminApiToken?.trim() ? rawAdminApiToken.trim() : undefined;
  const adminEmails = parseAdminIdentityList(overrides.adminEmails, parsedEnv.WISLE_ADMIN_EMAILS);
  const adminUserIds = parseExactIdList(overrides.adminUserIds, parsedEnv.WISLE_ADMIN_USER_IDS);
  const adminExternalSubjects = parseAdminExternalSubjects(
    overrides.adminExternalSubjects,
    parsedEnv.WISLE_ADMIN_EXTERNAL_SUBJECTS,
  );
  const rawSiteDir = overrides.siteDir ?? parsedEnv.WISLE_SITE_DIR;
  const siteDir = rawSiteDir?.trim() ? resolve(rawSiteDir.trim()) : undefined;
  const freeCloudSandboxMinutes = Math.max(
    0,
    Math.trunc(
      overrides.freeCloudSandboxMinutes ?? parsedEnv.WISLE_FREE_CLOUD_SANDBOX_MINUTES ?? 0,
    ),
  );
  const freeCloudSandboxMachineSize: SandboxMachineSize =
    overrides.freeCloudSandboxMachineSize ??
    parsedEnv.WISLE_FREE_CLOUD_SANDBOX_MACHINE_SIZE ??
    's_2c2g';
  const freeCloudSandboxCycleDays = Math.max(
    1,
    Math.trunc(
      overrides.freeCloudSandboxCycleDays ?? parsedEnv.WISLE_FREE_CLOUD_SANDBOX_CYCLE_DAYS ?? 30,
    ),
  );
  const requestedSubscriptionEnforce =
    overrides.subscriptionEnforce !== undefined
      ? overrides.subscriptionEnforce
      : parsedEnv.WISLE_SUBSCRIPTION_ENFORCE !== undefined
        ? parsedEnv.WISLE_SUBSCRIPTION_ENFORCE === 'true' ||
          parsedEnv.WISLE_SUBSCRIPTION_ENFORCE === '1'
        : false;
  const billingEnabled =
    overrides.billingEnabled !== undefined
      ? overrides.billingEnabled
      : parsedEnv.WISLE_BILLING_ENABLED !== undefined
        ? parsedEnv.WISLE_BILLING_ENABLED === 'true' ||
          parsedEnv.WISLE_BILLING_ENABLED === '1'
        : requestedSubscriptionEnforce;
  const cloudSandboxEnabled =
    overrides.cloudSandboxEnabled !== undefined
      ? overrides.cloudSandboxEnabled
      : parsedEnv.WISLE_CLOUD_SANDBOX_ENABLED !== undefined
        ? parsedEnv.WISLE_CLOUD_SANDBOX_ENABLED === 'true' ||
          parsedEnv.WISLE_CLOUD_SANDBOX_ENABLED === '1'
        : serverMode === 'self-hosted' || requestedSubscriptionEnforce;
  const subscriptionEnforce = billingEnabled ? requestedSubscriptionEnforce : false;
  const requestedPaidBillingEnabled =
    overrides.paidBillingEnabled !== undefined
      ? overrides.paidBillingEnabled
      : parsedEnv.WISLE_PAID_BILLING_ENABLED !== undefined
        ? parsedEnv.WISLE_PAID_BILLING_ENABLED === 'true' ||
          parsedEnv.WISLE_PAID_BILLING_ENABLED === '1'
        : billingEnabled && freeCloudSandboxMinutes === 0;
  const paidBillingEnabled = billingEnabled ? requestedPaidBillingEnabled : false;
  const oidcIdpEnabled =
    overrides.oidcIdpEnabled !== undefined
      ? overrides.oidcIdpEnabled
      : parsedEnv.WISLE_OIDC_IDP_ENABLED !== undefined
        ? parsedEnv.WISLE_OIDC_IDP_ENABLED === 'true' ||
          parsedEnv.WISLE_OIDC_IDP_ENABLED === '1'
        : serverMode === 'official';

  const port = overrides.port ?? parsedEnv.WISLE_PORT ?? 8787;
  const defaultExecutionMode: DefaultExecutionMode =
    serverMode === 'official' || subscriptionEnforce
      ? 'cloud_sandbox'
      : (overrides.defaultExecutionMode ??
        parsedEnv.WISLE_DEFAULT_EXECUTION_MODE ??
        'self_hosted_process');
  const rawSandboxControlUrl =
    overrides.sandboxControlUrl ??
    parsedEnv.WISLE_SANDBOX_CONTROL_URL ??
    `http://host.docker.internal:${port}`;
  const sandboxControlUrl = rawSandboxControlUrl.replace(/\/+$/, '');
  const rawMobileWebDistDir = overrides.mobileWebDistDir ?? parsedEnv.WISLE_MOBILE_WEB_DIR;
  const mobileWebDistDir = rawMobileWebDistDir?.trim()
    ? resolve(rawMobileWebDistDir.trim())
    : undefined;

  const sqlitePath = overrides.sqlitePath ?? parsedEnv.WISLE_SQLITE_PATH ?? './data/wisle-cloud.sqlite';
  const rawAvatarStorageRoot =
    overrides.avatarStorageRoot ??
    parsedEnv.WISLE_AVATAR_STORAGE_ROOT ??
    (sqlitePath !== ':memory:'
      ? join(dirname(resolve(sqlitePath)), 'avatars')
      : join(dirname(resolve(runnerWorkspaceRoot)), 'avatars'));
  const avatarStorageRoot = resolve(rawAvatarStorageRoot);
  const oauthAuthorizePath =
    overrides.oauthAuthorizePath ??
    parsedEnv.WISLE_OAUTH_AUTHORIZE_PATH ??
    (serverMode === 'official' ? '/login' : '/auth/authorize');
  const smtpConfigured =
    overrides.smtpConfigured ??
    Boolean(parsedEnv.WISLE_SMTP_HOST?.trim() && parsedEnv.WISLE_SMTP_FROM?.trim());

  const requestedOAuthAllowPrivate =
    overrides.oauthAllowPrivateEndpoints ??
    (parsedEnv.WISLE_OAUTH_ALLOW_PRIVATE_ENDPOINTS === 'true' ||
      parsedEnv.WISLE_OAUTH_ALLOW_PRIVATE_ENDPOINTS === '1');
  const oauthAllowPrivateEndpoints =
    serverMode === 'official' ? false : Boolean(requestedOAuthAllowPrivate);
  const rawAllowedPrivateHosts =
    overrides.oauthAllowedPrivateHosts ??
    (parsedEnv.WISLE_OAUTH_ALLOWED_PRIVATE_HOSTS
      ? parsedEnv.WISLE_OAUTH_ALLOWED_PRIVATE_HOSTS.split(',')
      : []);
  const oauthAllowedPrivateHosts =
    serverMode === 'official'
      ? []
      : Array.from(
          new Set(
            rawAllowedPrivateHosts
              .map((entry) => entry.trim().toLowerCase())
              .filter(Boolean),
          ),
        );

  return {
    serverId,
    serverMode,
    displayName: overrides.displayName ?? parsedEnv.WISLE_DISPLAY_NAME ?? 'Wisle Cloud',
    protocolVersion: '1.0',
    minClientVersion: overrides.minClientVersion ?? parsedEnv.WISLE_MIN_CLIENT_VERSION ?? '0.3.0',
    host: overrides.host ?? parsedEnv.WISLE_HOST ?? '127.0.0.1',
    port,
    dbDialect,
    sqlitePath,
    databaseUrl,
    jwtSecret,
    jwtIssuer: overrides.jwtIssuer ?? parsedEnv.WISLE_JWT_ISSUER ?? serverId,
    accessTokenTtlSec: overrides.accessTokenTtlSec ?? parsedEnv.WISLE_ACCESS_TOKEN_TTL_SEC ?? 900,
    refreshTokenTtlSec: overrides.refreshTokenTtlSec ?? parsedEnv.WISLE_REFRESH_TOKEN_TTL_SEC ?? 2_592_000,
    credentialsMasterKey,
    authMethods,
    githubClientId: overrides.githubClientId ?? parsedEnv.GITHUB_CLIENT_ID,
    githubClientSecret: overrides.githubClientSecret ?? parsedEnv.GITHUB_CLIENT_SECRET,
    googleClientId: overrides.googleClientId ?? parsedEnv.GOOGLE_CLIENT_ID,
    googleClientSecret: overrides.googleClientSecret ?? parsedEnv.GOOGLE_CLIENT_SECRET,
    externalOAuthProviders,
    runnerWorkspaceRoot,
    runnerCommand: overrides.runnerCommand ?? parsedEnv.WISLE_RUNNER_COMMAND,
    runnerEntryPath: overrides.runnerEntryPath ?? parsedEnv.WISLE_RUNNER_ENTRY_PATH,
    runnerIdleTimeoutMs:
      overrides.runnerIdleTimeoutMs ?? parsedEnv.WISLE_RUNNER_IDLE_TIMEOUT_MS ?? 300_000,
    runnerCrashBackoffMs:
      overrides.runnerCrashBackoffMs ?? parsedEnv.WISLE_RUNNER_CRASH_BACKOFF_MS ?? 150,
    runnerMaxCrashRestarts:
      overrides.runnerMaxCrashRestarts ?? parsedEnv.WISLE_RUNNER_MAX_CRASH_RESTARTS ?? 5,
    defaultExecutionMode,
    dockerBin: overrides.dockerBin ?? parsedEnv.WISLE_DOCKER_BIN ?? 'docker',
    dockerEngineUrl: overrides.dockerEngineUrl ?? parsedEnv.WISLE_DOCKER_ENGINE_URL,
    sandboxImage:
      overrides.sandboxImage ??
      parsedEnv.WISLE_SANDBOX_IMAGE ??
      'ghcr.io/wisle-ai/sandbox-harness:v1',
    sandboxControlUrl,
    sandboxContainerPort:
      overrides.sandboxContainerPort ?? parsedEnv.WISLE_SANDBOX_CONTAINER_PORT ?? 8788,
    sandboxMemoryLimit:
      overrides.sandboxMemoryLimit ?? parsedEnv.WISLE_SANDBOX_MEMORY_LIMIT ?? '2g',
    sandboxCpuLimit: overrides.sandboxCpuLimit ?? parsedEnv.WISLE_SANDBOX_CPU_LIMIT ?? '1',
    sandboxPidsLimit: overrides.sandboxPidsLimit ?? parsedEnv.WISLE_SANDBOX_PIDS_LIMIT ?? 256,
    sandboxUser: overrides.sandboxUser ?? parsedEnv.WISLE_SANDBOX_USER ?? '10001:10001',
    sandboxHealthTimeoutMs:
      overrides.sandboxHealthTimeoutMs ?? parsedEnv.WISLE_SANDBOX_HEALTH_TIMEOUT_MS ?? DEFAULT_SANDBOX_HEALTH_TIMEOUT_MS,
    sandboxHealthIntervalMs:
      overrides.sandboxHealthIntervalMs ?? parsedEnv.WISLE_SANDBOX_HEALTH_INTERVAL_MS ?? 100,
    sandboxWatchIntervalMs:
      overrides.sandboxWatchIntervalMs ?? parsedEnv.WISLE_SANDBOX_WATCH_INTERVAL_MS ?? 5_000,
    sandboxBillingTickMs:
      overrides.sandboxBillingTickMs ?? parsedEnv.WISLE_SANDBOX_BILLING_TICK_MS ?? 60_000,
    sandboxEnforceStorageOpt:
      overrides.sandboxEnforceStorageOpt ??
      (parsedEnv.WISLE_SANDBOX_ENFORCE_STORAGE_OPT === 'true' ||
        parsedEnv.WISLE_SANDBOX_ENFORCE_STORAGE_OPT === '1'),
    mobileWebDistDir,
    handoffStorageRoot,
    maxHandoffPackBytes,
    defaultHandoffTtlSec:
      overrides.defaultHandoffTtlSec ?? parsedEnv.WISLE_DEFAULT_HANDOFF_TTL_SEC ?? 3600,
    bundleStorageRoot,
    maxBundleBytes:
      overrides.maxBundleBytes ?? parsedEnv.WISLE_MAX_BUNDLE_BYTES ?? 50 * 1024 * 1024,
    maxBundleUncompressedBytes:
      overrides.maxBundleUncompressedBytes ??
      parsedEnv.WISLE_MAX_BUNDLE_UNCOMPRESSED_BYTES ??
      100 * 1024 * 1024,
    billingDefaultCurrency:
      overrides.billingDefaultCurrency ?? parsedEnv.WISLE_BILLING_CURRENCY ?? 'USD',
    billingDefaultQuotaLimitCents:
      overrides.billingDefaultQuotaLimitCents ??
      parsedEnv.WISLE_BILLING_DEFAULT_QUOTA_CENTS ??
      null,
    billingRequirePositiveBalance:
      overrides.billingRequirePositiveBalance ??
      (parsedEnv.WISLE_BILLING_REQUIRE_POSITIVE_BALANCE === 'true' ||
        parsedEnv.WISLE_BILLING_REQUIRE_POSITIVE_BALANCE === '1'),
    adminApiToken,
    adminEmails,
    adminUserIds,
    adminExternalSubjects,
    siteDir,
    billingEnabled,
    paidBillingEnabled,
    cloudSandboxEnabled,
    subscriptionEnforce,
    freeCloudSandboxMinutes,
    freeCloudSandboxMachineSize,
    freeCloudSandboxCycleDays,
    oidcIdpEnabled,
    maxProxyBodyBytes:
      overrides.maxProxyBodyBytes ?? parsedEnv.WISLE_MAX_PROXY_BODY_BYTES ?? 10 * 1024 * 1024,
    avatarStorageRoot,
    oauthAuthorizePath,
    smtpConfigured,
    publicOrigin: overrides.publicOrigin ?? parsedEnv.WISLE_PUBLIC_ORIGIN,
    trustProxyHeaders:
      overrides.trustProxyHeaders ??
      (parsedEnv.WISLE_TRUST_PROXY_HEADERS === 'true' ||
        parsedEnv.WISLE_TRUST_PROXY_HEADERS === '1'),
    mcpOAuthAllowedOrigins:
      overrides.mcpOAuthAllowedOrigins ??
      (parsedEnv.WISLE_MCP_OAUTH_ALLOWED_ORIGINS
        ? parsedEnv.WISLE_MCP_OAUTH_ALLOWED_ORIGINS.split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : []),
    oauthAllowPrivateEndpoints,
    oauthAllowedPrivateHosts,
    defaultModels: overrides.defaultModels ?? DEFAULT_MODELS,
    cloudSharingEnabled,
    driveStorageRoot,
    maxDriveArtifactBytes,
    wakeSchedulerIntervalMs,
    authGcIntervalMs,
    wsRelayMaxPayloadBytes,
    wsPreAuthMaxBytes,
    maxInFlightRpcsPerDevice,
    maxGlobalInFlightRpcs,
    creditsDefaultCycleGrantMilliCredits: overrides.creditsDefaultCycleGrantMilliCredits ?? 0,
    creditsCycleDurationMs: overrides.creditsCycleDurationMs ?? 30 * 24 * 60 * 60 * 1000,
    creditsHoldTtlMs: overrides.creditsHoldTtlMs ?? 15 * 60 * 1000,
    creditsCycleRefundGraceMs: overrides.creditsCycleRefundGraceMs ?? 15 * 60 * 1000,
    coldExportMaxRequestsPerWindow: overrides.coldExportMaxRequestsPerWindow ?? 10,
    coldExportWindowMs: overrides.coldExportWindowMs ?? 60_000,
    dataPlaneTokenMaxTtlSec: Math.min(300, Math.max(1, overrides.dataPlaneTokenMaxTtlSec ?? 300)),
    rateLimitEnabled,
    rateLimitMaxEntries,
  };
}
