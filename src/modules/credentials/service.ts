import { EventEmitter } from 'node:events';
import { randomUUID } from 'node:crypto';
import { and, desc, eq, isNull, lt, or } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { credentials, credentialUnsealAuditLogs, devices, users } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import {
  assertSafeOutboundUrl,
  createOutboundPolicyFromConfig,
  OutboundHttpError,
  securePostForm,
  type OutboundHttpPolicy,
} from '../../shared/outbound-http.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';
import type { CredentialRevokedEventPayload } from '../live-share/types.js';
import {
  DEFAULT_CREDENTIAL_KEY_VERSION,
  decryptCredentialPayload,
  encryptCredentialEnvelope,
  maskSecretPreview,
  type EncryptedBlob,
} from './crypto.js';

export const OAUTH_BROKER_SAFETY_WINDOW_MS = 5 * 60 * 1000; // > 5 min prevents pi-ai client-side race refresh
export const DEFAULT_OAUTH_MINT_MIN_TTL_SEC = 360;
export const DEFAULT_UNSEAL_TTL_SEC = 900;
export const MAX_CREDENTIAL_ENV_KEYS = 32;
export const CREDENTIAL_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

const DEFAULT_LEASE_TTL_MS = 15_000;
const DEFAULT_WAIT_TIMEOUT_MS = 10_000;
const DEFAULT_UNSEAL_RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_UNSEAL_RATE_LIMIT_MAX = 60;

export type CredentialScope = 'personal' | 'space';
export type CredentialAuthKind = 'api_key' | 'oauth';
export type CredentialStatus = 'active' | 'reauth_required' | 'revoked';

const POSIX_ENV_REF_RE = CREDENTIAL_ENV_KEY_RE;

const PROVIDER_ENV_REFS: Readonly<Record<string, readonly string[]>> = {
  deepseek: ['DEEPSEEK_API_KEY'],
  openai: ['OPENAI_API_KEY'],
  anthropic: ['ANTHROPIC_API_KEY'],
  google: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'],
  gemini: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'],
  openrouter: ['OPENROUTER_API_KEY'],
  groq: ['GROQ_API_KEY'],
  xai: ['XAI_API_KEY'],
  mistral: ['MISTRAL_API_KEY'],
  moonshot: ['MOONSHOT_API_KEY', 'KIMI_API_KEY'],
  kimi: ['MOONSHOT_API_KEY', 'KIMI_API_KEY'],
  qwen: ['DASHSCOPE_API_KEY', 'QWEN_API_KEY'],
  dashscope: ['DASHSCOPE_API_KEY', 'QWEN_API_KEY'],
  zhipu: ['ZHIPU_API_KEY', 'GLM_API_KEY'],
  glm: ['ZHIPU_API_KEY', 'GLM_API_KEY'],
  minimax: ['MINIMAX_API_KEY'],
  cohere: ['COHERE_API_KEY'],
  perplexity: ['PERPLEXITY_API_KEY'],
  together: ['TOGETHER_API_KEY'],
  fireworks: ['FIREWORKS_API_KEY'],
  siliconflow: ['SILICONFLOW_API_KEY'],
  volcengine: ['ARK_API_KEY', 'VOLCENGINE_API_KEY'],
  ark: ['ARK_API_KEY', 'VOLCENGINE_API_KEY'],
};

const MODEL_ENV_REF_TO_PROVIDERS: ReadonlyMap<string, ReadonlySet<string>> = (() => {
  const map = new Map<string, Set<string>>();
  for (const [provider, refs] of Object.entries(PROVIDER_ENV_REFS)) {
    const norm = provider.trim().toLowerCase();
    for (const ref of refs) {
      let group = map.get(ref);
      if (!group) {
        group = new Set<string>();
        map.set(ref, group);
      }
      group.add(norm);
    }
  }
  return map;
})();

function getModelEnvRefProviderGroup(ref: string): ReadonlySet<string> | null {
  return MODEL_ENV_REF_TO_PROVIDERS.get(ref) ?? null;
}

function getProviderAliasGroup(provider: string): ReadonlySet<string> {
  const norm = provider.trim().toLowerCase();
  const group = new Set<string>();
  if (!norm) return group;
  group.add(norm);
  const refs = PROVIDER_ENV_REFS[norm];
  if (refs) {
    for (const ref of refs) {
      const siblings = MODEL_ENV_REF_TO_PROVIDERS.get(ref);
      if (siblings) {
        for (const sibling of siblings) {
          group.add(sibling);
        }
      }
    }
  }
  return group;
}

function providerMatchesEnvRef(provider: string, ref: string): boolean {
  const norm = provider.trim().toLowerCase();
  if (!norm) return false;
  const known = PROVIDER_ENV_REFS[norm];
  if (known && known.includes(ref)) return true;
  const derived = `${norm.replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase()}_API_KEY`;
  return derived === ref;
}

function parseCredentialRecordKey(rawKey: string | undefined): { scope: string | null; id: string } | null {
  if (typeof rawKey !== 'string') return null;
  const trimmed = rawKey.trim();
  if (!trimmed || trimmed.includes('..') || trimmed.includes('\\')) return null;
  const parts = trimmed.split('/');
  if (parts.length === 1 && parts[0]) return { scope: null, id: parts[0] };
  if (parts.length === 2 && parts[0] && parts[1]) return { scope: parts[0], id: parts[1] };
  return null;
}

export interface ApiKeySecretPayload {
  apiKey?: string;
  baseUrl?: string;
  env?: Record<string, string>;
  extraEnv?: Record<string, string>;
}

export interface OAuthSecretPayload {
  accessToken: string;
  refreshToken: string;
  expiresAtMs: number;
  tokenUrl?: string;
  clientId?: string;
  clientSecret?: string;
  serverUrl?: string;
  scopes?: string[];
}

/**
 * Public credential metadata view. Strictly omits ciphertext, apiKey, accessToken, and refreshToken.
 */
export interface CredentialPublicMeta {
  id: string;
  scope: CredentialScope;
  ownerUserId: string;
  spaceId: string | null;
  provider: string;
  modelPattern: string;
  authKind: CredentialAuthKind;
  label: string;
  maskedPreview: string;
  envKeys: string[];
  keyVersion: number;
  status: CredentialStatus;
  expiresAtMs: number | null;
  refreshVersion: number;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface UnsealedCredentialResult {
  id: string;
  credentialId: string;
  provider: string;
  scope: CredentialScope;
  spaceId: string | null;
  maskedPreview: string;
  envKeys: string[];
  keyVersion: number;
  ttlSec: number;
  expiresAtMs: number;
  secret: {
    apiKey?: string;
    env?: Record<string, string>;
    baseUrl?: string;
  };
}

export type CredentialRevokedListener = (event: CredentialRevokedEventPayload) => void;

export interface UnsealRateLimitOptions {
  windowMs: number;
  maxRequests: number;
}

export interface OAuthRefreshInput {
  credentialId: string;
  provider: string;
  refreshToken: string;
  tokenUrl?: string;
  clientId?: string;
  clientSecret?: string;
  scopes?: string[];
}

export interface OAuthRefreshOutput {
  accessToken: string;
  refreshToken: string;
  expiresAtMs: number;
}

export class OAuthPermanentRefreshError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OAuthPermanentRefreshError';
  }
}

export type UpstreamOAuthRefresher = (input: OAuthRefreshInput) => Promise<OAuthRefreshOutput>;
export type UpstreamCredentialRevoker = (input: {
  credentialId: string;
  provider: string;
  authKind: CredentialAuthKind;
  secret: ApiKeySecretPayload | OAuthSecretPayload;
}) => Promise<void>;

export interface ModelRouteResolution {
  source: 'personal' | 'space' | 'server_default';
  credentialId: string | null;
  provider: string;
  model: string;
  actorUserId: string;
  executionOwnerId: string;
  fallbackBlocked: boolean;
}

export function normalizeAndValidateEnvKeys(
  rawKeys: readonly string[] | undefined,
  fieldName = 'envKeys',
): string[] {
  if (!rawKeys || rawKeys.length === 0) return [];
  const seen = new Set<string>();
  for (const key of rawKeys) {
    if (typeof key !== 'string' || !CREDENTIAL_ENV_KEY_RE.test(key)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${fieldName} contains an invalid environment variable name`,
      });
    }
    seen.add(key);
    if (seen.size > MAX_CREDENTIAL_ENV_KEYS) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${fieldName} cannot exceed ${MAX_CREDENTIAL_ENV_KEYS} unique keys`,
      });
    }
  }
  return Array.from(seen);
}

function parseStoredEnvKeys(rawJson: string | null | undefined): string[] {
  if (!rawJson) return [];
  try {
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return [];
    const seen = new Set<string>();
    for (const item of parsed) {
      if (typeof item === 'string' && CREDENTIAL_ENV_KEY_RE.test(item)) {
        seen.add(item);
        if (seen.size >= MAX_CREDENTIAL_ENV_KEYS) break;
      }
    }
    return Array.from(seen);
  } catch {
    return [];
  }
}

function normalizeSecretEnvMap(
  env: Record<string, string> | undefined,
  extraEnv: Record<string, string> | undefined,
): Record<string, string> | undefined {
  const merged: Record<string, string> = {};
  const entries: Array<[string, unknown]> = [];
  if (extraEnv && typeof extraEnv === 'object' && !Array.isArray(extraEnv)) {
    entries.push(...Object.entries(extraEnv));
  }
  if (env && typeof env === 'object' && !Array.isArray(env)) {
    entries.push(...Object.entries(env));
  }
  if (entries.length === 0) return undefined;

  for (const [k, v] of entries) {
    if (!CREDENTIAL_ENV_KEY_RE.test(k)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `secret.env contains an invalid environment variable name`,
      });
    }
    if (typeof v !== 'string') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `secret.env values must be strings`,
      });
    }
    merged[k] = v;
  }
  const keys = Object.keys(merged);
  if (keys.length > MAX_CREDENTIAL_ENV_KEYS) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `secret.env cannot exceed ${MAX_CREDENTIAL_ENV_KEYS} keys`,
    });
  }
  return keys.length > 0 ? merged : undefined;
}

function extractMergedEnvFromDecrypted(secret: ApiKeySecretPayload): Record<string, string> | undefined {
  const merged: Record<string, string> = {};
  if (secret.extraEnv && typeof secret.extraEnv === 'object' && !Array.isArray(secret.extraEnv)) {
    for (const [k, v] of Object.entries(secret.extraEnv)) {
      if (typeof v === 'string' && CREDENTIAL_ENV_KEY_RE.test(k)) {
        merged[k] = v;
      }
    }
  }
  if (secret.env && typeof secret.env === 'object' && !Array.isArray(secret.env)) {
    for (const [k, v] of Object.entries(secret.env)) {
      if (typeof v === 'string' && CREDENTIAL_ENV_KEY_RE.test(k)) {
        merged[k] = v;
      }
    }
  }
  return Object.keys(merged).length > 0 ? merged : undefined;
}

function rowToEncryptedBlob(row: typeof credentials.$inferSelect): EncryptedBlob {
  return {
    ciphertext: row.ciphertext,
    iv: row.iv,
    authTag: row.authTag,
    dekWrapped: row.dekWrapped,
    dekIv: row.dekIv,
    dekAuthTag: row.dekAuthTag,
    keyVersion: row.keyVersion,
  };
}

function toPublicMeta(row: typeof credentials.$inferSelect): CredentialPublicMeta {
  return {
    id: row.id,
    scope: row.scope as CredentialScope,
    ownerUserId: row.ownerUserId,
    spaceId: row.spaceId,
    provider: row.provider,
    modelPattern: row.modelPattern,
    authKind: row.authKind as CredentialAuthKind,
    label: row.label,
    maskedPreview: row.maskedPreview,
    envKeys: parseStoredEnvKeys(row.envKeysJson),
    keyVersion: row.keyVersion ?? DEFAULT_CREDENTIAL_KEY_VERSION,
    status: row.status as CredentialStatus,
    expiresAtMs: row.expiresAtMs,
    refreshVersion: row.refreshVersion,
    createdAtMs: row.createdAtMs,
    updatedAtMs: row.updatedAtMs,
  };
}

function matchesModelPattern(pattern: string, model: string): boolean {
  if (pattern === '*' || pattern === model) return true;
  if (pattern.endsWith('*')) {
    return model.startsWith(pattern.slice(0, -1));
  }
  return false;
}

export class CredentialsService {
  private readonly leaseEvents = new EventEmitter();
  private readonly outboundPolicy: OutboundHttpPolicy;
  private readonly unsealRateBuckets = new Map<string, number[]>();
  private readonly unsealRateLimit: UnsealRateLimitOptions;
  private oauthRefresher: UpstreamOAuthRefresher;
  private upstreamRevoker?: UpstreamCredentialRevoker;
  private subscriptionService?: SubscriptionService;
  private onCredentialRevoked?: CredentialRevokedListener;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    deps: {
      oauthRefresher?: UpstreamOAuthRefresher;
      upstreamRevoker?: UpstreamCredentialRevoker;
      subscriptionService?: SubscriptionService;
      outboundPolicy?: Partial<OutboundHttpPolicy>;
      onCredentialRevoked?: CredentialRevokedListener;
      unsealRateLimit?: Partial<UnsealRateLimitOptions>;
    } = {},
  ) {
    this.leaseEvents.setMaxListeners(100);
    this.subscriptionService = deps.subscriptionService;
    this.onCredentialRevoked = deps.onCredentialRevoked;
    this.unsealRateLimit = {
      windowMs:
        deps.unsealRateLimit?.windowMs && deps.unsealRateLimit.windowMs > 0
          ? deps.unsealRateLimit.windowMs
          : DEFAULT_UNSEAL_RATE_LIMIT_WINDOW_MS,
      maxRequests:
        deps.unsealRateLimit?.maxRequests && deps.unsealRateLimit.maxRequests > 0
          ? deps.unsealRateLimit.maxRequests
          : DEFAULT_UNSEAL_RATE_LIMIT_MAX,
    };
    this.outboundPolicy = createOutboundPolicyFromConfig(config, deps.outboundPolicy);
    this.oauthRefresher =
      deps.oauthRefresher ??
      (async (input) => {
        if (!input.tokenUrl) {
          throw new AppError({
            code: 'CREDENTIAL_REAUTH_REQUIRED',
            status: 409,
            message: 'No upstream OAuth tokenUrl or refresher configured',
          });
        }
        const form = new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: input.refreshToken,
        });
        if (input.clientId) form.set('client_id', input.clientId);
        if (input.clientSecret) form.set('client_secret', input.clientSecret);
        if (input.scopes && input.scopes.length > 0) {
          form.set('scope', input.scopes.join(' '));
        }

        let res;
        try {
          res = await securePostForm(input.tokenUrl, form.toString(), {
            policy: this.outboundPolicy,
            headers: {
              'content-type': 'application/x-www-form-urlencoded',
              accept: 'application/json',
            },
          });
        } catch (err) {
          if (err instanceof OutboundHttpError) {
            console.warn(
              JSON.stringify({
                event: 'oauth_refresh_outbound_error',
                credentialId: input.credentialId,
                provider: input.provider,
                reason: err.reason,
              }),
            );
            if (
              err.reason === 'BLOCKED_TARGET' ||
              err.reason === 'INVALID_URL' ||
              err.reason === 'REDIRECT_BLOCKED'
            ) {
              throw new AppError({
                code: 'VALIDATION_ERROR',
                status: 400,
                message: 'Upstream OAuth endpoint is not allowed',
              });
            }
          }
          throw new AppError({
            code: 'CREDENTIAL_LEASE_TIMEOUT',
            status: 503,
            message: 'Upstream OAuth token refresh failed',
            retryable: true,
          });
        }

        let bodyJson: Record<string, unknown> = {};
        try {
          const parsed = res.json();
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            bodyJson = parsed as Record<string, unknown>;
          }
        } catch {
          // Non-JSON upstream error body
        }

        if (res.status < 200 || res.status >= 300) {
          const errCode = typeof bodyJson.error === 'string' ? bodyJson.error : '';
          console.warn(
            JSON.stringify({
              event: 'oauth_refresh_upstream_error',
              credentialId: input.credentialId,
              provider: input.provider,
              status: res.status,
              ...(errCode ? { errorCode: errCode } : {}),
            }),
          );
          if (
            res.status === 400 ||
            res.status === 401 ||
            errCode === 'invalid_grant' ||
            errCode === 'invalid_client'
          ) {
            throw new OAuthPermanentRefreshError(
              'Upstream OAuth token refresh was rejected; re-authorization is required',
            );
          }
          throw new AppError({
            code: 'CREDENTIAL_LEASE_TIMEOUT',
            status: 503,
            message: 'Upstream OAuth token refresh failed',
            retryable: true,
          });
        }

        const accessToken =
          typeof bodyJson.access_token === 'string' ? bodyJson.access_token : '';
        if (!accessToken) {
          throw new OAuthPermanentRefreshError('Upstream OAuth refresh omitted access_token');
        }
        const nextRefreshToken =
          typeof bodyJson.refresh_token === 'string' && bodyJson.refresh_token.length > 0
            ? bodyJson.refresh_token
            : input.refreshToken;
        const expiresInSec =
          typeof bodyJson.expires_in === 'number' && bodyJson.expires_in > 0
            ? bodyJson.expires_in
            : 3600;
        const expiresAtMs =
          typeof bodyJson.expires_at_ms === 'number' && bodyJson.expires_at_ms > Date.now()
            ? bodyJson.expires_at_ms
            : Date.now() + expiresInSec * 1000;

        return {
          accessToken,
          refreshToken: nextRefreshToken,
          expiresAtMs,
        };
      });
    this.upstreamRevoker = deps.upstreamRevoker;
  }

  setOAuthRefresher(refresher: UpstreamOAuthRefresher): void {
    this.oauthRefresher = refresher;
  }

  setUpstreamRevoker(revoker: UpstreamCredentialRevoker): void {
    this.upstreamRevoker = revoker;
  }

  setOnCredentialRevoked(listener: CredentialRevokedListener | undefined): void {
    this.onCredentialRevoked = listener;
  }

  private emitCredentialRevoked(row: typeof credentials.$inferSelect): void {
    if (!this.onCredentialRevoked) return;
    try {
      this.onCredentialRevoked({
        type: 'credential.revoked',
        credentialId: row.id,
        id: row.id,
        ownerUserId: row.ownerUserId,
        spaceId: row.spaceId,
      });
    } catch {
      // Best-effort broadcast hook; never fail mutation after DB commit
    }
  }

  private recordUnsealAudit(input: {
    actorUserId: string;
    deviceId?: string | null;
    credentialId: string;
    spaceId?: string | null;
    outcome: 'ok' | 'denied';
    errorCode?: string | null;
    ip?: string | null;
    createdAtMs?: number;
  }): void {
    try {
      this.db
        .insert(credentialUnsealAuditLogs)
        .values({
          id: newId('cua'),
          actorUserId: input.actorUserId,
          deviceId: input.deviceId ?? null,
          credentialId: input.credentialId,
          spaceId: input.spaceId ?? null,
          outcome: input.outcome,
          errorCode: input.errorCode ?? null,
          ip: input.ip ?? null,
          createdAtMs: input.createdAtMs ?? Date.now(),
        })
        .run();
    } catch {
      // Avoid masking auth errors if actorUserId does not exist in users FK table
    }
  }

  private consumeUnsealRateLimit(actorUserId: string, deviceId: string | null, nowMs: number): boolean {
    const key = `${actorUserId}:${deviceId ?? '__no_device__'}`;
    const cutoff = nowMs - this.unsealRateLimit.windowMs;
    const bucket = this.unsealRateBuckets.get(key) ?? [];
    const active = bucket.filter((ts) => ts > cutoff);
    if (active.length >= this.unsealRateLimit.maxRequests) {
      this.unsealRateBuckets.set(key, active);
      return false;
    }
    active.push(nowMs);
    this.unsealRateBuckets.set(key, active);
    if (this.unsealRateBuckets.size > 4096) {
      for (const [bucketKey, timestamps] of this.unsealRateBuckets.entries()) {
        if (timestamps.length === 0 || (timestamps[timestamps.length - 1] ?? 0) <= cutoff) {
          this.unsealRateBuckets.delete(bucketKey);
        }
      }
    }
    return true;
  }

  upsertCredential(
    actorUserId: string,
    input: {
      id?: string;
      scope: CredentialScope;
      spaceId?: string | null;
      provider: string;
      modelPattern?: string;
      authKind: CredentialAuthKind;
      label: string;
      envKeys?: string[];
      secret: ApiKeySecretPayload | OAuthSecretPayload;
    },
  ): CredentialPublicMeta {
    const provider = input.provider.trim().toLowerCase();
    const modelPattern = (input.modelPattern || '*').trim();
    const spaceId = input.scope === 'space' ? (input.spaceId ?? null) : null;

    let normalizedSecret: ApiKeySecretPayload | OAuthSecretPayload = input.secret;
    let derivedEnvKeys: string[] = [];

    if (input.authKind === 'oauth') {
      const oauthSecret = input.secret as OAuthSecretPayload;
      if (oauthSecret.tokenUrl) {
        assertSafeOutboundUrl(oauthSecret.tokenUrl, 'secret.tokenUrl', this.outboundPolicy);
      }
      if (oauthSecret.serverUrl) {
        assertSafeOutboundUrl(oauthSecret.serverUrl, 'secret.serverUrl', this.outboundPolicy);
      }
      derivedEnvKeys = normalizeAndValidateEnvKeys(input.envKeys, 'envKeys');
    } else {
      const apiKeySecret = input.secret as ApiKeySecretPayload;
      const cleanApiKey =
        typeof apiKeySecret.apiKey === 'string' && apiKeySecret.apiKey.length > 0
          ? apiKeySecret.apiKey
          : undefined;
      const cleanBaseUrl =
        typeof apiKeySecret.baseUrl === 'string' && apiKeySecret.baseUrl.trim().length > 0
          ? apiKeySecret.baseUrl.trim()
          : undefined;
      const mergedEnv = normalizeSecretEnvMap(apiKeySecret.env, apiKeySecret.extraEnv);
      if (!cleanApiKey && !mergedEnv) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'api_key credential requires secret.apiKey or non-empty secret.env',
        });
      }
      const explicitEnvKeys = normalizeAndValidateEnvKeys(input.envKeys, 'envKeys');
      derivedEnvKeys = normalizeAndValidateEnvKeys(
        [...explicitEnvKeys, ...(mergedEnv ? Object.keys(mergedEnv) : [])],
        'envKeys',
      );
      normalizedSecret = {
        ...(cleanApiKey ? { apiKey: cleanApiKey } : {}),
        ...(cleanBaseUrl ? { baseUrl: cleanBaseUrl } : {}),
        ...(mergedEnv ? { env: mergedEnv } : {}),
      };
    }

    let spaceExecutionOwnerId: string | null = null;
    if (input.scope === 'space') {
      if (!spaceId) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'spaceId is required when credential scope is space',
        });
      }
      const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
        requireAdmin: true,
      });
      spaceExecutionOwnerId = execCtx.executionOwnerId;
    }

    const now = Date.now();
    const id = input.id?.trim() || newId('cred');
    const existing = this.db.select().from(credentials).where(eq(credentials.id, id)).get();
    if (existing) {
      this.assertCanManageCredential(actorUserId, existing);
      if (input.scope !== existing.scope || spaceId !== (existing.spaceId ?? null)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Cannot change scope or spaceId of an existing credential',
        });
      }
    } else {
      const quotaOwnerId =
        input.scope === 'space' && spaceExecutionOwnerId ? spaceExecutionOwnerId : actorUserId;
      this.subscriptionService?.assertCredentialCreateAllowed(quotaOwnerId);
    }

    const ownerUserId = existing ? existing.ownerUserId : actorUserId;
    let maskedPreview = '***';
    if (input.authKind === 'api_key') {
      const apiSecret = normalizedSecret as ApiKeySecretPayload;
      if (apiSecret.apiKey) {
        maskedPreview = maskSecretPreview(apiSecret.apiKey);
      } else if (apiSecret.env) {
        const firstValue = Object.values(apiSecret.env).find((val) => val.trim().length > 0);
        maskedPreview = firstValue ? maskSecretPreview(firstValue) : '***';
      }
    } else {
      maskedPreview = maskSecretPreview((normalizedSecret as OAuthSecretPayload).accessToken);
    }
    const expiresAtMs =
      input.authKind === 'oauth' ? (normalizedSecret as OAuthSecretPayload).expiresAtMs : null;

    const blob = encryptCredentialEnvelope(
      this.config.credentialsMasterKey,
      normalizedSecret,
      {
        credentialId: id,
        scope: input.scope,
        ownerUserId,
        spaceId,
      },
      DEFAULT_CREDENTIAL_KEY_VERSION,
    );
    const envKeysJson = JSON.stringify(derivedEnvKeys);

    if (existing) {
      this.db
        .update(credentials)
        .set({
          provider,
          modelPattern,
          authKind: input.authKind,
          label: input.label.trim(),
          maskedPreview,
          ciphertext: blob.ciphertext,
          iv: blob.iv,
          authTag: blob.authTag,
          envKeysJson,
          dekWrapped: blob.dekWrapped,
          dekIv: blob.dekIv,
          dekAuthTag: blob.dekAuthTag,
          keyVersion: blob.keyVersion,
          status: 'active',
          expiresAtMs,
          refreshVersion: existing.refreshVersion + 1,
          refreshLeaseOwner: null,
          refreshLeaseUntilMs: null,
          updatedAtMs: now,
        })
        .where(eq(credentials.id, id))
        .run();
    } else {
      this.db
        .insert(credentials)
        .values({
          id,
          scope: input.scope,
          ownerUserId,
          spaceId,
          provider,
          modelPattern,
          authKind: input.authKind,
          label: input.label.trim(),
          maskedPreview,
          ciphertext: blob.ciphertext,
          iv: blob.iv,
          authTag: blob.authTag,
          envKeysJson,
          dekWrapped: blob.dekWrapped,
          dekIv: blob.dekIv,
          dekAuthTag: blob.dekAuthTag,
          keyVersion: blob.keyVersion,
          status: 'active',
          expiresAtMs,
          refreshVersion: 1,
          refreshLeaseOwner: null,
          refreshLeaseUntilMs: null,
          createdAtMs: now,
          updatedAtMs: now,
        })
        .run();
    }

    return toPublicMeta(this.db.select().from(credentials).where(eq(credentials.id, id)).get()!);
  }

  updateCredentialMeta(
    actorUserId: string,
    credentialId: string,
    patch: {
      label?: string;
      modelPattern?: string;
      envKeys?: string[];
    },
  ): CredentialPublicMeta {
    const row = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get();
    if (!row) {
      throw new AppError({
        code: 'CREDENTIAL_NOT_FOUND',
        status: 404,
        message: `Credential ${credentialId} not found`,
      });
    }
    this.assertCanManageCredential(actorUserId, row);
    if (row.status === 'revoked') {
      throw new AppError({
        code: 'CREDENTIAL_REVOKED',
        status: 403,
        message: `Credential ${credentialId} has been revoked`,
      });
    }

    const nextLabel = patch.label !== undefined ? patch.label.trim() : row.label;
    const nextModelPattern =
      patch.modelPattern !== undefined ? patch.modelPattern.trim() : row.modelPattern;
    const nextEnvKeysJson =
      patch.envKeys !== undefined
        ? JSON.stringify(normalizeAndValidateEnvKeys(patch.envKeys, 'envKeys'))
        : row.envKeysJson;

    this.db
      .update(credentials)
      .set({
        label: nextLabel,
        modelPattern: nextModelPattern,
        envKeysJson: nextEnvKeysJson,
        updatedAtMs: Date.now(),
      })
      .where(eq(credentials.id, credentialId))
      .run();

    return toPublicMeta(
      this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get()!,
    );
  }

  private assertCanReadCredentialMeta(
    actorUserId: string,
    row: typeof credentials.$inferSelect,
  ): void {
    if (row.scope === 'personal') {
      if (row.ownerUserId !== actorUserId) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Cannot access another user personal credential',
        });
      }
      return;
    }
    if (!row.spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Space credential missing spaceId',
      });
    }
    this.identity.resolveExecutionContext(actorUserId, row.spaceId);
  }

  private assertCanMintCredentialToken(
    actorUserId: string,
    row: typeof credentials.$inferSelect,
  ): void {
    if (row.scope === 'personal') {
      if (row.ownerUserId !== actorUserId) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Cannot mint access token for another user personal credential',
        });
      }
      return;
    }
    if (!row.spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Space credential missing spaceId',
      });
    }
    // Viewers cannot mint Space OAuth access tokens (rest-api-v1 §4.2 & §5.3).
    this.identity.resolveExecutionContext(actorUserId, row.spaceId, { requireWrite: true });
  }

  private assertCanManageCredential(
    actorUserId: string,
    row: typeof credentials.$inferSelect,
  ): void {
    if (row.scope === 'personal') {
      if (row.ownerUserId !== actorUserId) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Cannot modify another user personal credential',
        });
      }
      return;
    }
    if (!row.spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Space credential missing spaceId',
      });
    }
    this.identity.resolveExecutionContext(actorUserId, row.spaceId, { requireAdmin: true });
  }

  listCredentials(actorUserId: string, spaceId?: string): CredentialPublicMeta[] {
    const personalRows = this.db
      .select()
      .from(credentials)
      .where(and(eq(credentials.scope, 'personal'), eq(credentials.ownerUserId, actorUserId)))
      .all();

    let spaceRows: (typeof credentials.$inferSelect)[] = [];
    if (spaceId) {
      this.identity.resolveExecutionContext(actorUserId, spaceId);
      spaceRows = this.db
        .select()
        .from(credentials)
        .where(and(eq(credentials.scope, 'space'), eq(credentials.spaceId, spaceId)))
        .all();
    }

    return [...personalRows, ...spaceRows].map(toPublicMeta);
  }

  getCredentialMeta(actorUserId: string, credentialId: string): CredentialPublicMeta {
    const row = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get();
    if (!row) {
      throw new AppError({
        code: 'CREDENTIAL_NOT_FOUND',
        status: 404,
        message: `Credential ${credentialId} not found`,
      });
    }
    this.assertCanReadCredentialMeta(actorUserId, row);
    return toPublicMeta(row);
  }

  async deleteCredential(
    actorUserId: string,
    credentialId: string,
    options: { revokeUpstream?: boolean } = {},
  ): Promise<{ deleted: true; upstreamRevoked: boolean }> {
    const row = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get();
    if (!row) {
      throw new AppError({
        code: 'CREDENTIAL_NOT_FOUND',
        status: 404,
        message: `Credential ${credentialId} not found`,
      });
    }
    this.assertCanManageCredential(actorUserId, row);

    let upstreamRevoked = false;
    if (options.revokeUpstream && this.upstreamRevoker) {
      const secret = decryptCredentialPayload<ApiKeySecretPayload | OAuthSecretPayload>(
        this.config.credentialsMasterKey,
        rowToEncryptedBlob(row),
        {
          credentialId: row.id,
          scope: row.scope,
          ownerUserId: row.ownerUserId,
          spaceId: row.spaceId,
        },
      );
      await this.upstreamRevoker({
        credentialId: row.id,
        provider: row.provider,
        authKind: row.authKind as CredentialAuthKind,
        secret,
      });
      upstreamRevoked = true;
    }

    // Physical deletion removes ciphertext immediately.
    this.db.delete(credentials).where(eq(credentials.id, credentialId)).run();
    this.emitCredentialRevoked(row);
    return { deleted: true, upstreamRevoked };
  }

  revokeCredential(actorUserId: string, credentialId: string): CredentialPublicMeta {
    const row = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get();
    if (!row) {
      throw new AppError({
        code: 'CREDENTIAL_NOT_FOUND',
        status: 404,
        message: `Credential ${credentialId} not found`,
      });
    }
    this.assertCanManageCredential(actorUserId, row);

    this.db
      .update(credentials)
      .set({
        status: 'revoked',
        refreshLeaseOwner: null,
        refreshLeaseUntilMs: null,
        updatedAtMs: Date.now(),
      })
      .where(eq(credentials.id, credentialId))
      .run();

    const updated = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get()!;
    this.emitCredentialRevoked(updated);
    return toPublicMeta(updated);
  }

  /**
   * Dedicated, audited, rate-limited Mode A unseal for static `api_key` credentials.
   * Strictly separate from `GET /api/v1/credentials` metadata listing.
   */
  unsealCredential(
    actorUserId: string,
    credentialId: string,
    options: {
      spaceId?: string | null;
      deviceId?: string | null;
      authEpoch?: number;
      ip?: string | null;
    } = {},
  ): UnsealedCredentialResult {
    const requestedSpaceId = options.spaceId ?? null;
    const requestedDeviceId = options.deviceId ?? null;
    const ip = options.ip ?? null;
    const nowMs = Date.now();

    const deny = (err: AppError, spaceIdOverride?: string | null): never => {
      this.recordUnsealAudit({
        actorUserId,
        deviceId: requestedDeviceId,
        credentialId,
        spaceId: spaceIdOverride !== undefined ? spaceIdOverride : requestedSpaceId,
        outcome: 'denied',
        errorCode: err.code,
        ip,
        createdAtMs: nowMs,
      });
      throw err;
    };

    // 1. Enforce fresh authEpoch against users.auth_epoch in DB.
    const userRow = this.db.select().from(users).where(eq(users.id, actorUserId)).get();
    if (!userRow) {
      throw new AppError({
        code: 'UNAUTHORIZED',
        status: 401,
        message: 'Authenticated user does not exist',
      });
    }
    const currentUserAuthEpoch = userRow.authEpoch ?? 1;
    if (
      typeof options.authEpoch !== 'number' ||
      !Number.isInteger(options.authEpoch) ||
      options.authEpoch < currentUserAuthEpoch
    ) {
      deny(
        new AppError({
          code: 'AUTH_EPOCH_STALE',
          status: 401,
          message: 'Authentication epoch is missing or stale; re-authentication is required',
          details: {
            currentAuthEpoch: currentUserAuthEpoch,
            tokenAuthEpoch: options.authEpoch ?? null,
          },
        }),
      );
    }

    // 2. Enforce per-user / per-device sliding-window rate limit.
    if (!this.consumeUnsealRateLimit(actorUserId, requestedDeviceId, nowMs)) {
      deny(
        new AppError({
          code: 'RATE_LIMITED',
          status: 429,
          message: 'Credential unseal rate limit exceeded',
          retryable: true,
        }),
      );
    }

    // 3. Verify optional deviceId exists, belongs to actorUserId, and is not revoked.
    if (requestedDeviceId) {
      const deviceRow = this.db.select().from(devices).where(eq(devices.id, requestedDeviceId)).get();
      if (!deviceRow || deviceRow.ownerUserId !== actorUserId) {
        deny(
          new AppError({
            code: 'CREDENTIAL_UNSEAL_DENIED',
            status: 403,
            message: 'Device is not authorized to unseal credentials for this account',
          }),
        );
      }
      if (deviceRow!.revokedAtMs !== null) {
        deny(
          new AppError({
            code: 'DEVICE_REVOKED',
            status: 403,
            message: 'Revoked device cannot unseal credentials',
          }),
        );
      }
    }

    // 4. Verify credential exists, caller has access, is not revoked, and is static api_key.
    const row = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get();
    if (!row) {
      deny(
        new AppError({
          code: 'CREDENTIAL_NOT_FOUND',
          status: 404,
          message: `Credential ${credentialId} not found`,
        }),
      );
    }

    const effectiveSpaceId = row!.spaceId ?? requestedSpaceId;
    try {
      this.assertCanMintCredentialToken(actorUserId, row!);
    } catch (err) {
      if (err instanceof AppError) {
        deny(err, effectiveSpaceId);
      }
      throw err;
    }

    if (row!.scope === 'space' && requestedSpaceId && row!.spaceId !== requestedSpaceId) {
      deny(
        new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: 'Credential does not belong to the requested space',
        }),
        requestedSpaceId,
      );
    }

    if (row!.status === 'revoked' || row!.status !== 'active') {
      deny(
        new AppError({
          code: 'CREDENTIAL_REVOKED',
          status: 403,
          message: `Credential ${credentialId} is revoked or inactive`,
        }),
        effectiveSpaceId,
      );
    }

    if (row!.authKind !== 'api_key') {
      deny(
        new AppError({
          code: 'CREDENTIAL_NOT_UNSEALABLE',
          status: 403,
          message: 'Only static api_key credentials can be unsealed',
        }),
        effectiveSpaceId,
      );
    }

    // 5. Decrypt secret via Mode A envelope (or legacy fallback) and strip any OAuth fields.
    let decrypted: ApiKeySecretPayload;
    try {
      decrypted = decryptCredentialPayload<ApiKeySecretPayload>(
        this.config.credentialsMasterKey,
        rowToEncryptedBlob(row!),
        {
          credentialId: row!.id,
          scope: row!.scope,
          ownerUserId: row!.ownerUserId,
          spaceId: row!.spaceId,
        },
      );
    } catch (err) {
      if (err instanceof AppError) {
        deny(err, effectiveSpaceId);
      }
      throw err;
    }

    const cleanApiKey =
      typeof decrypted.apiKey === 'string' && decrypted.apiKey.length > 0
        ? decrypted.apiKey
        : undefined;
    const cleanEnv = extractMergedEnvFromDecrypted(decrypted);
    const cleanBaseUrl =
      typeof decrypted.baseUrl === 'string' && decrypted.baseUrl.length > 0
        ? decrypted.baseUrl
        : undefined;

    const storedEnvKeys = parseStoredEnvKeys(row!.envKeysJson);
    const envKeys = normalizeAndValidateEnvKeys(
      [...storedEnvKeys, ...(cleanEnv ? Object.keys(cleanEnv) : [])],
      'envKeys',
    );

    const ttlSec = DEFAULT_UNSEAL_TTL_SEC;
    const expiresAtMs = nowMs + ttlSec * 1000;

    this.recordUnsealAudit({
      actorUserId,
      deviceId: requestedDeviceId,
      credentialId: row!.id,
      spaceId: effectiveSpaceId,
      outcome: 'ok',
      errorCode: null,
      ip,
      createdAtMs: nowMs,
    });

    return {
      id: row!.id,
      credentialId: row!.id,
      provider: row!.provider,
      scope: row!.scope as CredentialScope,
      spaceId: row!.spaceId,
      maskedPreview: row!.maskedPreview,
      envKeys,
      keyVersion: row!.keyVersion ?? DEFAULT_CREDENTIAL_KEY_VERSION,
      ttlSec,
      expiresAtMs,
      secret: {
        ...(cleanApiKey ? { apiKey: cleanApiKey } : {}),
        ...(cleanEnv ? { env: cleanEnv } : {}),
        ...(cleanBaseUrl ? { baseUrl: cleanBaseUrl } : {}),
      },
    };
  }

  private waitForLeaseChange(credentialId: string, maxWaitMs: number): Promise<void> {
    return new Promise((resolve) => {
      const eventName = `lease:${credentialId}`;
      let done = false;
      const onNotify = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.leaseEvents.off(eventName, onNotify);
        resolve();
      };
      const timer = setTimeout(onNotify, maxWaitMs);
      this.leaseEvents.once(eventName, onNotify);
    });
  }

  private notifyLeaseChange(credentialId: string): void {
    this.leaseEvents.emit(`lease:${credentialId}`);
  }

  /**
   * Mode A OAuth Token Broker:
   * - Never returns refreshToken.
   * - Ensures returned access_token has > 5min TTL remaining.
   * - Uses DB atomic lease mutex so N concurrent callers trigger at most 1 upstream refresh.
   */
  async mintAccessToken(
    actorUserId: string,
    credentialId: string,
    options: { minTtlSec?: number; waitTimeoutMs?: number; leaseTtlMs?: number } = {},
  ): Promise<{
    credentialId: string;
    provider: string;
    accessToken: string;
    tokenType: 'Bearer';
    expiresAtMs: number;
    expiresInSec: number;
    refreshed: boolean;
  }> {
    const minTtlMs = Math.max(
      OAUTH_BROKER_SAFETY_WINDOW_MS,
      (options.minTtlSec ?? DEFAULT_OAUTH_MINT_MIN_TTL_SEC) * 1000,
    );
    const waitTimeoutMs = options.waitTimeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS;
    const leaseTtlMs = options.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS;
    const deadlineMs = Date.now() + waitTimeoutMs;

    while (true) {
      const row = this.db.select().from(credentials).where(eq(credentials.id, credentialId)).get();
      if (!row) {
        throw new AppError({
          code: 'CREDENTIAL_NOT_FOUND',
          status: 404,
          message: `Credential ${credentialId} not found`,
        });
      }
      this.assertCanMintCredentialToken(actorUserId, row);

      if (row.authKind !== 'oauth') {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Access token broker only applies to OAuth credentials',
        });
      }
      if (row.status === 'revoked') {
        throw new AppError({
          code: 'CREDENTIAL_REVOKED',
          status: 403,
          message: `Credential ${credentialId} has been revoked`,
        });
      }
      if (row.status === 'reauth_required') {
        throw new AppError({
          code: 'CREDENTIAL_REAUTH_REQUIRED',
          status: 409,
          message: 'Upstream OAuth credential requires re-authorization',
        });
      }

      const secret = decryptCredentialPayload<OAuthSecretPayload>(
        this.config.credentialsMasterKey,
        rowToEncryptedBlob(row),
        {
          credentialId: row.id,
          scope: row.scope,
          ownerUserId: row.ownerUserId,
          spaceId: row.spaceId,
        },
      );

      const now = Date.now();
      const remainingMs = secret.expiresAtMs - now;
      if (remainingMs > minTtlMs) {
        return {
          credentialId: row.id,
          provider: row.provider,
          accessToken: secret.accessToken,
          tokenType: 'Bearer',
          expiresAtMs: secret.expiresAtMs,
          expiresInSec: Math.max(1, Math.floor(remainingMs / 1000)),
          refreshed: false,
        };
      }

      const leaseOwner = `lease_${randomUUID()}`;
      const observedVersion = row.refreshVersion;
      const claimed = this.db
        .update(credentials)
        .set({
          refreshLeaseOwner: leaseOwner,
          refreshLeaseUntilMs: now + leaseTtlMs,
        })
        .where(
          and(
            eq(credentials.id, row.id),
            eq(credentials.refreshVersion, observedVersion),
            or(isNull(credentials.refreshLeaseUntilMs), lt(credentials.refreshLeaseUntilMs, now)),
          ),
        )
        .run();

      if (claimed.changes === 1) {
        try {
          if (!secret.refreshToken) {
            throw new OAuthPermanentRefreshError('Stored OAuth credential has no refresh_token');
          }
          const refreshed = await this.oauthRefresher({
            credentialId: row.id,
            provider: row.provider,
            refreshToken: secret.refreshToken,
            tokenUrl: secret.tokenUrl,
            clientId: secret.clientId,
            clientSecret: secret.clientSecret,
            scopes: secret.scopes,
          });

          const nextPayload: OAuthSecretPayload = {
            ...secret,
            accessToken: refreshed.accessToken,
            refreshToken: refreshed.refreshToken,
            expiresAtMs: refreshed.expiresAtMs,
          };
          const nextBlob = encryptCredentialEnvelope(
            this.config.credentialsMasterKey,
            nextPayload,
            {
              credentialId: row.id,
              scope: row.scope,
              ownerUserId: row.ownerUserId,
              spaceId: row.spaceId,
            },
            DEFAULT_CREDENTIAL_KEY_VERSION,
          );
          const commitMs = Date.now();
          this.db
            .update(credentials)
            .set({
              maskedPreview: maskSecretPreview(nextPayload.accessToken),
              ciphertext: nextBlob.ciphertext,
              iv: nextBlob.iv,
              authTag: nextBlob.authTag,
              dekWrapped: nextBlob.dekWrapped,
              dekIv: nextBlob.dekIv,
              dekAuthTag: nextBlob.dekAuthTag,
              keyVersion: nextBlob.keyVersion,
              status: 'active',
              expiresAtMs: nextPayload.expiresAtMs,
              refreshVersion: observedVersion + 1,
              refreshLeaseOwner: null,
              refreshLeaseUntilMs: null,
              updatedAtMs: commitMs,
            })
            .where(and(eq(credentials.id, row.id), eq(credentials.refreshLeaseOwner, leaseOwner)))
            .run();

          this.notifyLeaseChange(row.id);

          return {
            credentialId: row.id,
            provider: row.provider,
            accessToken: nextPayload.accessToken,
            tokenType: 'Bearer',
            expiresAtMs: nextPayload.expiresAtMs,
            expiresInSec: Math.max(1, Math.floor((nextPayload.expiresAtMs - commitMs) / 1000)),
            refreshed: true,
          };
        } catch (err) {
          const isPermanent = err instanceof OAuthPermanentRefreshError;
          this.db
            .update(credentials)
            .set({
              status: isPermanent ? 'reauth_required' : row.status,
              refreshVersion: observedVersion + 1,
              refreshLeaseOwner: null,
              refreshLeaseUntilMs: null,
              updatedAtMs: Date.now(),
            })
            .where(and(eq(credentials.id, row.id), eq(credentials.refreshLeaseOwner, leaseOwner)))
            .run();
          this.notifyLeaseChange(row.id);
          if (isPermanent) {
            throw new AppError({
              code: 'CREDENTIAL_REAUTH_REQUIRED',
              status: 409,
              message: err.message,
            });
          }
          throw err;
        }
      }

      // Another worker/request holds the DB refresh lease; wait for lease release or version bump.
      const remainingWait = deadlineMs - Date.now();
      if (remainingWait <= 0) {
        throw new AppError({
          code: 'CREDENTIAL_LEASE_TIMEOUT',
          status: 503,
          message: 'Timed out waiting for concurrent OAuth token refresh lease',
          retryable: true,
        });
      }
      await this.waitForLeaseChange(row.id, Math.min(50, remainingWait));
    }
  }

  /**
   * 3-tier model route resolution: Personal > Space > Server Default.
   */
  resolveModelRoute(input: {
    actorUserId: string;
    spaceId: string;
    provider: string;
    model: string;
    blockServerFallback?: boolean;
  }): ModelRouteResolution {
    const provider = input.provider.trim().toLowerCase();
    const model = input.model.trim();
    const execCtx = this.identity.resolveExecutionContext(input.actorUserId, input.spaceId);
    const fallbackBlocked = Boolean(input.blockServerFallback || execCtx.space.blockServerFallback);

    // Tier 1: Personal credential belonging to actorUserId.
    const personalCandidates = this.db
      .select()
      .from(credentials)
      .where(
        and(
          eq(credentials.scope, 'personal'),
          eq(credentials.ownerUserId, input.actorUserId),
          eq(credentials.provider, provider),
          eq(credentials.status, 'active'),
        ),
      )
      .all();
    const personalMatch = personalCandidates.find((r) => matchesModelPattern(r.modelPattern, model));
    if (personalMatch) {
      return {
        source: 'personal',
        credentialId: personalMatch.id,
        provider,
        model,
        actorUserId: input.actorUserId,
        executionOwnerId: personalMatch.ownerUserId,
        fallbackBlocked,
      };
    }

    // Tier 2: Space shared credential.
    const spaceCandidates = this.db
      .select()
      .from(credentials)
      .where(
        and(
          eq(credentials.scope, 'space'),
          eq(credentials.spaceId, input.spaceId),
          eq(credentials.provider, provider),
          eq(credentials.status, 'active'),
        ),
      )
      .all();
    const spaceMatch = spaceCandidates.find((r) => matchesModelPattern(r.modelPattern, model));
    if (spaceMatch) {
      return {
        source: 'space',
        credentialId: spaceMatch.id,
        provider,
        model,
        actorUserId: input.actorUserId,
        executionOwnerId: execCtx.executionOwnerId,
        fallbackBlocked,
      };
    }

    // Tier 3: Server default quota pool.
    if (fallbackBlocked) {
      throw new AppError({
        code: 'MODEL_FALLBACK_BLOCKED',
        status: 403,
        message: 'No personal or space credential found and server fallback is blocked',
      });
    }

    const defaultMatch = this.config.defaultModels.find(
      (m) => m.provider.toLowerCase() === provider && m.model === model,
    );
    if (!defaultMatch) {
      throw new AppError({
        code: 'MODEL_ROUTE_UNAVAILABLE',
        status: 404,
        message: `Model ${provider}/${model} has no configured route or server default`,
      });
    }

    return {
      source: 'server_default',
      credentialId: null,
      provider,
      model,
      actorUserId: input.actorUserId,
      executionOwnerId: execCtx.executionOwnerId,
      fallbackBlocked,
    };
  }

  private listOrderedActiveRows(actorUserId: string, spaceId: string): {
    isTeamSpace: boolean;
    rows: Array<typeof credentials.$inferSelect>;
  } {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    const spaceRows = this.db
      .select()
      .from(credentials)
      .where(
        and(
          eq(credentials.scope, 'space'),
          eq(credentials.spaceId, spaceId),
          eq(credentials.status, 'active'),
        ),
      )
      .orderBy(desc(credentials.updatedAtMs))
      .all();

    if (execCtx.space.kind === 'team') {
      return { isTeamSpace: true, rows: spaceRows };
    }

    const personalRows = this.db
      .select()
      .from(credentials)
      .where(
        and(
          eq(credentials.scope, 'personal'),
          eq(credentials.ownerUserId, actorUserId),
          eq(credentials.status, 'active'),
        ),
      )
      .orderBy(desc(credentials.updatedAtMs))
      .all();

    return { isTeamSpace: false, rows: [...personalRows, ...spaceRows] };
  }

  private resolveTeamSpaceMissReason(
    spaceId: string,
    providerGroup: ReadonlySet<string>,
  ): { code: 'CREDENTIAL_REAUTH_REQUIRED' | 'SPACE_CREDENTIAL_NOT_CONFIGURED'; message: string } | undefined {
    const allSpaceRows = this.db
      .select()
      .from(credentials)
      .where(and(eq(credentials.scope, 'space'), eq(credentials.spaceId, spaceId)))
      .all();

    const groupEnvRefs = new Set<string>();
    for (const provider of providerGroup) {
      const refs = PROVIDER_ENV_REFS[provider];
      if (refs) {
        for (const ref of refs) {
          groupEnvRefs.add(ref);
        }
      }
    }

    const matchedRows = allSpaceRows.filter((row) => {
      const normProvider = row.provider.trim().toLowerCase();
      if (providerGroup.has(normProvider)) {
        return true;
      }
      if (groupEnvRefs.size > 0) {
        const storedKeys = parseStoredEnvKeys(row.envKeysJson);
        if (storedKeys.some((k) => groupEnvRefs.has(k))) {
          return true;
        }
      }
      return false;
    });

    if (matchedRows.some((row) => row.status === 'active')) {
      return undefined;
    }
    if (matchedRows.some((row) => row.status === 'reauth_required')) {
      return {
        code: 'CREDENTIAL_REAUTH_REQUIRED',
        message:
          'The space credential for this provider needs to be reconnected. Ask a space admin to re-authorize it.',
      };
    }
    return {
      code: 'SPACE_CREDENTIAL_NOT_CONFIGURED',
      message:
        'This team space has no key for this provider. Ask a space admin to add a space credential.',
    };
  }

  private decryptApiKeyRow(actorUserId: string, row: typeof credentials.$inferSelect): ApiKeySecretPayload {
    this.assertCanMintCredentialToken(actorUserId, row);
    return decryptCredentialPayload<ApiKeySecretPayload>(
      this.config.credentialsMasterKey,
      rowToEncryptedBlob(row),
      {
        credentialId: row.id,
        scope: row.scope,
        ownerUserId: row.ownerUserId,
        spaceId: row.spaceId,
      },
    );
  }

  /**
   * Serve Mode A credential queries (`resolve-ref`, `describe-ref`, `read-record`, `list-records`)
   * from `dsh-cloud`'s `cloud-credential-decorator` inside an isolated Space runner.
   */
  async handleRunnerCredentialRequest(
    actorUserId: string,
    spaceId: string,
    req: { action: string; ref?: string; key?: string },
  ): Promise<Record<string, unknown>> {
    const { isTeamSpace, rows: orderedRows } = this.listOrderedActiveRows(actorUserId, spaceId);

    switch (req.action) {
      case 'resolve-ref': {
        const ref = typeof req.ref === 'string' ? req.ref.trim() : '';
        if (!POSIX_ENV_REF_RE.test(ref)) {
          return { ok: true, hit: false };
        }
        for (const row of orderedRows) {
          if (row.authKind !== 'api_key') continue;
          const secret = this.decryptApiKeyRow(actorUserId, row);
          const mergedEnv = extractMergedEnvFromDecrypted(secret);
          const envValue = mergedEnv?.[ref];
          if (typeof envValue === 'string' && envValue.length > 0) {
            return { ok: true, hit: true, value: envValue, source: 'cloud-sync' };
          }
          if (providerMatchesEnvRef(row.provider, ref) && secret.apiKey) {
            return { ok: true, hit: true, value: secret.apiKey, source: 'cloud-sync' };
          }
        }
        if (isTeamSpace) {
          const providerGroup = getModelEnvRefProviderGroup(ref);
          if (providerGroup) {
            const reason = this.resolveTeamSpaceMissReason(spaceId, providerGroup);
            return { ok: true, hit: false, localFallback: false, ...(reason ? { reason } : {}) };
          }
        }
        return { ok: true, hit: false };
      }

      case 'describe-ref': {
        const ref = typeof req.ref === 'string' ? req.ref.trim() : '';
        if (!POSIX_ENV_REF_RE.test(ref)) {
          return { ok: true, hit: false };
        }
        const matched = orderedRows.find(
          (row) =>
            row.authKind === 'api_key' &&
            (parseStoredEnvKeys(row.envKeysJson).includes(ref) ||
              providerMatchesEnvRef(row.provider, ref)),
        );
        if (!matched) {
          if (isTeamSpace && getModelEnvRefProviderGroup(ref)) {
            return { ok: true, hit: false, localFallback: false };
          }
          return { ok: true, hit: false };
        }
        return {
          ok: true,
          hit: true,
          configured: true,
          source: 'cloud-sync',
          writable: false,
          ...(matched.maskedPreview ? { masked: matched.maskedPreview } : {}),
        };
      }

      case 'read-record': {
        const parsed = parseCredentialRecordKey(req.key);
        if (!parsed) {
          return { ok: true, hit: false };
        }
        const idLower = parsed.id.toLowerCase();
        const candidates = orderedRows.filter(
          (row) =>
            ((!parsed.scope || parsed.scope === 'llm-pi-ai') &&
              row.provider.trim().toLowerCase() === idLower) ||
            row.id === parsed.id ||
            (row.authKind === 'api_key' &&
              (!parsed.scope || parsed.scope === 'env' || parsed.scope === 'mcp') &&
              parseStoredEnvKeys(row.envKeysJson).includes(parsed.id)),
        );
        for (const row of candidates) {
          if (row.authKind === 'oauth') {
            try {
              const minted = await this.mintAccessToken(actorUserId, row.id);
              if (minted.expiresAtMs - Date.now() <= OAUTH_BROKER_SAFETY_WINDOW_MS) {
                continue;
              }
              return {
                ok: true,
                hit: true,
                source: 'cloud-sync',
                record: {
                  kind: 'grant',
                  payload: {
                    type: 'oauth',
                    access: minted.accessToken,
                    expires: minted.expiresAtMs,
                  },
                },
              };
            } catch {
              continue;
            }
          }
          if (row.authKind === 'api_key') {
            const secret = this.decryptApiKeyRow(actorUserId, row);
            const mergedEnv = extractMergedEnvFromDecrypted(secret);
            if (secret.apiKey || mergedEnv) {
              return {
                ok: true,
                hit: true,
                source: 'cloud-sync',
                record: {
                  kind: 'api-key',
                  ...(secret.apiKey ? { key: secret.apiKey } : {}),
                  ...(mergedEnv ? { env: { ...mergedEnv } } : {}),
                },
              };
            }
          }
        }
        if (isTeamSpace && parsed.scope === 'llm-pi-ai') {
          const providerGroup = getProviderAliasGroup(parsed.id);
          const reason = this.resolveTeamSpaceMissReason(spaceId, providerGroup);
          return { ok: true, hit: false, localFallback: false, ...(reason ? { reason } : {}) };
        }
        return { ok: true, hit: false };
      }

      case 'list-records': {
        const seenKeys = new Set<string>();
        const records: Array<{ key: string; kind: 'grant' | 'api-key'; source: 'cloud-sync' }> = [];
        for (const row of orderedRows) {
          const slug = row.provider.trim().toLowerCase();
          if (!slug) continue;
          const recordKey = `llm-pi-ai/${slug}`;
          if (seenKeys.has(recordKey)) continue;
          seenKeys.add(recordKey);
          records.push({
            key: recordKey,
            kind: row.authKind === 'oauth' ? 'grant' : 'api-key',
            source: 'cloud-sync',
          });
        }
        return {
          ok: true,
          hit: records.length > 0,
          records,
          ...(isTeamSpace ? { localFallback: false } : {}),
        };
      }

      default:
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Unsupported cloud credential action: ${req.action}`,
        });
    }
  }
}
