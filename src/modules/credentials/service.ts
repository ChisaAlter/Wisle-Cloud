import { EventEmitter } from 'node:events';
import { randomUUID } from 'node:crypto';
import { and, desc, eq, isNull, lt, or } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { credentials } from '../../db/schema.js';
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
import {
  decryptCredentialPayload,
  encryptCredentialPayload,
  maskSecretPreview,
} from './crypto.js';

export const OAUTH_BROKER_SAFETY_WINDOW_MS = 5 * 60 * 1000; // > 5 min prevents pi-ai client-side race refresh
const DEFAULT_LEASE_TTL_MS = 15_000;
const DEFAULT_WAIT_TIMEOUT_MS = 10_000;

export type CredentialScope = 'personal' | 'space';
export type CredentialAuthKind = 'api_key' | 'oauth';

const POSIX_ENV_REF_RE = /^[A-Z_][A-Z0-9_]*$/;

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
  apiKey: string;
  baseUrl?: string;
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
  status: 'active' | 'reauth_required';
  expiresAtMs: number | null;
  refreshVersion: number;
  createdAtMs: number;
  updatedAtMs: number;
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
    status: row.status as 'active' | 'reauth_required',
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
  private oauthRefresher: UpstreamOAuthRefresher;
  private upstreamRevoker?: UpstreamCredentialRevoker;
  private subscriptionService?: SubscriptionService;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    deps: {
      oauthRefresher?: UpstreamOAuthRefresher;
      upstreamRevoker?: UpstreamCredentialRevoker;
      subscriptionService?: SubscriptionService;
      outboundPolicy?: Partial<OutboundHttpPolicy>;
    } = {},
  ) {
    this.leaseEvents.setMaxListeners(100);
    this.subscriptionService = deps.subscriptionService;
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
      secret: ApiKeySecretPayload | OAuthSecretPayload;
    },
  ): CredentialPublicMeta {
    const provider = input.provider.trim().toLowerCase();
    const modelPattern = (input.modelPattern || '*').trim();
    const spaceId = input.scope === 'space' ? (input.spaceId ?? null) : null;

    if (input.authKind === 'oauth') {
      const oauthSecret = input.secret as OAuthSecretPayload;
      if (oauthSecret.tokenUrl) {
        assertSafeOutboundUrl(oauthSecret.tokenUrl, 'secret.tokenUrl', this.outboundPolicy);
      }
      if (oauthSecret.serverUrl) {
        assertSafeOutboundUrl(oauthSecret.serverUrl, 'secret.serverUrl', this.outboundPolicy);
      }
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
    const maskedPreview =
      input.authKind === 'api_key'
        ? maskSecretPreview((input.secret as ApiKeySecretPayload).apiKey)
        : maskSecretPreview((input.secret as OAuthSecretPayload).accessToken);
    const expiresAtMs =
      input.authKind === 'oauth' ? (input.secret as OAuthSecretPayload).expiresAtMs : null;

    const blob = encryptCredentialPayload(this.config.credentialsMasterKey, input.secret, {
      credentialId: id,
      scope: input.scope,
      ownerUserId,
      spaceId,
    });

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
        { ciphertext: row.ciphertext, iv: row.iv, authTag: row.authTag },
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
    return { deleted: true, upstreamRevoked };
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
    const minTtlMs = Math.max(OAUTH_BROKER_SAFETY_WINDOW_MS, (options.minTtlSec ?? 300) * 1000);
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
      if (row.status === 'reauth_required') {
        throw new AppError({
          code: 'CREDENTIAL_REAUTH_REQUIRED',
          status: 409,
          message: 'Upstream OAuth credential requires re-authorization',
        });
      }

      const secret = decryptCredentialPayload<OAuthSecretPayload>(
        this.config.credentialsMasterKey,
        { ciphertext: row.ciphertext, iv: row.iv, authTag: row.authTag },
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
          const nextBlob = encryptCredentialPayload(this.config.credentialsMasterKey, nextPayload, {
            credentialId: row.id,
            scope: row.scope,
            ownerUserId: row.ownerUserId,
            spaceId: row.spaceId,
          });
          const commitMs = Date.now();
          this.db
            .update(credentials)
            .set({
              maskedPreview: maskSecretPreview(nextPayload.accessToken),
              ciphertext: nextBlob.ciphertext,
              iv: nextBlob.iv,
              authTag: nextBlob.authTag,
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

  private listOrderedActiveRows(actorUserId: string, spaceId: string) {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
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

    return [...personalRows, ...spaceRows];
  }

  private decryptApiKeyRow(actorUserId: string, row: typeof credentials.$inferSelect): ApiKeySecretPayload {
    this.assertCanMintCredentialToken(actorUserId, row);
    return decryptCredentialPayload<ApiKeySecretPayload>(
      this.config.credentialsMasterKey,
      { ciphertext: row.ciphertext, iv: row.iv, authTag: row.authTag },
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
    const orderedRows = this.listOrderedActiveRows(actorUserId, spaceId);

    switch (req.action) {
      case 'resolve-ref': {
        const ref = typeof req.ref === 'string' ? req.ref.trim() : '';
        if (!POSIX_ENV_REF_RE.test(ref)) {
          return { ok: true, hit: false };
        }
        for (const row of orderedRows) {
          if (row.authKind !== 'api_key') continue;
          const secret = this.decryptApiKeyRow(actorUserId, row);
          const extraValue = secret.extraEnv?.[ref];
          if (typeof extraValue === 'string' && extraValue.length > 0) {
            return { ok: true, hit: true, value: extraValue, source: 'cloud-sync' };
          }
          if (providerMatchesEnvRef(row.provider, ref) && secret.apiKey) {
            return { ok: true, hit: true, value: secret.apiKey, source: 'cloud-sync' };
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
          (row) => row.authKind === 'api_key' && providerMatchesEnvRef(row.provider, ref),
        );
        if (!matched) {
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
            row.id === parsed.id,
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
            if (secret.apiKey || secret.extraEnv) {
              return {
                ok: true,
                hit: true,
                source: 'cloud-sync',
                record: {
                  kind: 'api-key',
                  ...(secret.apiKey ? { key: secret.apiKey } : {}),
                  ...(secret.extraEnv ? { env: { ...secret.extraEnv } } : {}),
                },
              };
            }
          }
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
        return { ok: true, hit: records.length > 0, records };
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
