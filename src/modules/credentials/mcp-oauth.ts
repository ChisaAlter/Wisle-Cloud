import { randomBytes } from 'node:crypto';
import { and, eq, isNull } from 'drizzle-orm';
import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { mcpOAuthStates } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import {
  assertSafeOutboundUrl,
  createOutboundPolicyFromConfig,
  OutboundHttpError,
  securePostForm,
  type OutboundHttpPolicy,
} from '../../shared/outbound-http.js';
import { computePkceS256Challenge } from '../auth/crypto.js';
import { isAllowedRedirectUri } from '../auth/service.js';
import type { IdentityService } from '../identity/service.js';
import { decryptCredentialPayload, encryptCredentialPayload } from './crypto.js';
import type { CredentialPublicMeta, CredentialsService, CredentialScope } from './service.js';

const MCP_OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

export interface McpOAuthTokenExchangeResult {
  accessToken: string;
  refreshToken?: string;
  expiresInSec?: number;
  expiresAtMs?: number;
  tokenType?: string;
  scopes?: string[];
}

export type McpOAuthCodeExchanger = (input: {
  tokenEndpoint: string;
  code: string;
  redirectUri: string;
  clientId: string;
  clientSecret?: string;
  codeVerifier: string;
}) => Promise<McpOAuthTokenExchangeResult>;

interface EncryptedMcpOAuthStateSecret {
  codeVerifier: string;
  clientSecret?: string;
}

const StartMcpOAuthSchema = z.object({
  scope: z.enum(['personal', 'space']).default('personal'),
  spaceId: z.string().min(1).nullable().optional(),
  provider: z.string().min(1).max(120).optional(),
  serverName: z.string().min(1).max(120).optional(),
  serverUrl: z.string().url(),
  authorizationEndpoint: z.string().url(),
  tokenEndpoint: z.string().url(),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).optional(),
  scopes: z.array(z.string().min(1)).optional(),
  label: z.string().min(1).max(120).optional(),
  credentialId: z.string().min(1).optional(),
  returnUrl: z.string().min(1).optional(),
  callbackBaseUrl: z.string().url().optional(),
});

function assertHttpOrHttpsUrl(raw: string, fieldName: string): void {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must be a valid URL`,
    });
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must use http or https protocol`,
    });
  }
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function defaultMcpCodeExchanger(
  input: {
    tokenEndpoint: string;
    code: string;
    redirectUri: string;
    clientId: string;
    clientSecret?: string;
    codeVerifier: string;
  },
  policy: OutboundHttpPolicy,
): Promise<McpOAuthTokenExchangeResult> {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    client_id: input.clientId,
    code_verifier: input.codeVerifier,
  });
  if (input.clientSecret) {
    form.set('client_secret', input.clientSecret);
  }

  let res;
  try {
    res = await securePostForm(input.tokenEndpoint, form.toString(), {
      policy,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
    });
  } catch (err) {
    if (err instanceof OutboundHttpError) {
      console.warn(
        JSON.stringify({
          event: 'mcp_oauth_exchange_outbound_error',
          reason: err.reason,
        }),
      );
    }
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: 'MCP OAuth token exchange failed',
    });
  }

  let payload: Record<string, unknown> = {};
  try {
    const parsed = res.json();
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      payload = parsed as Record<string, unknown>;
    }
  } catch {
    // Non-JSON token endpoint error
  }

  if (res.status < 200 || res.status >= 300) {
    const errCode = typeof payload.error === 'string' ? payload.error : '';
    console.warn(
      JSON.stringify({
        event: 'mcp_oauth_exchange_upstream_error',
        status: res.status,
        ...(errCode ? { errorCode: errCode } : {}),
      }),
    );
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: 'MCP OAuth token exchange failed',
    });
  }

  const accessToken = typeof payload.access_token === 'string' ? payload.access_token : '';
  if (!accessToken) {
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: 'MCP OAuth token response missing access_token',
    });
  }

  const scopeRaw = typeof payload.scope === 'string' ? payload.scope : undefined;
  return {
    accessToken,
    refreshToken:
      typeof payload.refresh_token === 'string' ? payload.refresh_token : undefined,
    expiresInSec: typeof payload.expires_in === 'number' ? payload.expires_in : undefined,
    expiresAtMs: typeof payload.expires_at_ms === 'number' ? payload.expires_at_ms : undefined,
    tokenType: typeof payload.token_type === 'string' ? payload.token_type : undefined,
    scopes: scopeRaw
      ? scopeRaw
          .split(/\s+/)
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined,
  };
}

export class McpOAuthService {
  private readonly outboundPolicy: OutboundHttpPolicy;
  private readonly codeExchanger: McpOAuthCodeExchanger;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly credentials: CredentialsService,
    codeExchanger?: McpOAuthCodeExchanger,
    options?: { outboundPolicy?: Partial<OutboundHttpPolicy> },
  ) {
    this.outboundPolicy = createOutboundPolicyFromConfig(config, options?.outboundPolicy);
    this.codeExchanger =
      codeExchanger ?? ((input) => defaultMcpCodeExchanger(input, this.outboundPolicy));
  }

  startMcpOAuth(
    actorUserId: string,
    defaultCallbackBaseUrl: string,
    input: {
      scope: CredentialScope;
      spaceId?: string | null;
      provider?: string;
      serverName?: string;
      serverUrl: string;
      authorizationEndpoint: string;
      tokenEndpoint: string;
      clientId: string;
      clientSecret?: string;
      scopes?: string[];
      label?: string;
      credentialId?: string;
      returnUrl?: string;
      callbackBaseUrl?: string;
    },
  ) {
    assertSafeOutboundUrl(input.serverUrl, 'serverUrl', this.outboundPolicy);
    assertSafeOutboundUrl(input.authorizationEndpoint, 'authorizationEndpoint', this.outboundPolicy);
    assertSafeOutboundUrl(input.tokenEndpoint, 'tokenEndpoint', this.outboundPolicy);

    const spaceId = input.scope === 'space' ? (input.spaceId ?? null) : null;
    if (input.scope === 'space') {
      if (!spaceId) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'spaceId is required when MCP OAuth scope is space',
        });
      }
      this.identity.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    }

    if (input.returnUrl && !isAllowedRedirectUri(input.returnUrl)) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: `Disallowed returnUrl: ${input.returnUrl}`,
      });
    }

    const rawName = (input.provider || input.serverName || new URL(input.serverUrl).hostname)
      .trim()
      .toLowerCase();
    const provider = rawName.startsWith('mcp:') ? rawName : `mcp:${rawName}`;
    const label = input.label?.trim() || `HTTP MCP (${rawName})`;

    if (input.credentialId) {
      const existing = this.credentials.getCredentialMeta(actorUserId, input.credentialId);
      if (existing.scope !== input.scope || (existing.spaceId ?? null) !== spaceId) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Cannot re-authorize MCP credential across different scope or spaceId',
        });
      }
    }

    const allowedOrigins = new Set<string>();
    try {
      allowedOrigins.add(new URL(defaultCallbackBaseUrl).origin);
    } catch {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid default callback origin',
      });
    }
    if (this.config.publicOrigin) {
      allowedOrigins.add(new URL(this.config.publicOrigin).origin);
    }
    for (const origin of this.config.mcpOAuthAllowedOrigins) {
      try {
        allowedOrigins.add(new URL(origin).origin);
      } catch {
        // Ignore malformed optional config entry
      }
    }

    let baseCallbackOrigin: string;
    if (input.callbackBaseUrl) {
      assertHttpOrHttpsUrl(input.callbackBaseUrl, 'callbackBaseUrl');
      const parsedCb = new URL(input.callbackBaseUrl);
      if (
        parsedCb.username !== '' ||
        parsedCb.password !== '' ||
        (parsedCb.pathname !== '/' && parsedCb.pathname !== '') ||
        parsedCb.search !== '' ||
        parsedCb.hash !== '' ||
        !allowedOrigins.has(parsedCb.origin)
      ) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Disallowed MCP OAuth callbackBaseUrl: ${parsedCb.origin}`,
        });
      }
      baseCallbackOrigin = parsedCb.origin;
    } else {
      baseCallbackOrigin = new URL(defaultCallbackBaseUrl).origin;
    }
    const redirectUri = `${baseCallbackOrigin}/api/v1/mcp-oauth/callback`;

    const state = `mcps_${randomBytes(24).toString('base64url')}`;
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = computePkceS256Challenge(codeVerifier);
    const now = Date.now();
    const expiresAtMs = now + MCP_OAUTH_STATE_TTL_MS;

    const encryptedSecret = encryptCredentialPayload(
      this.config.credentialsMasterKey,
      {
        codeVerifier,
        ...(input.clientSecret ? { clientSecret: input.clientSecret } : {}),
      } satisfies EncryptedMcpOAuthStateSecret,
      {
        credentialId: state,
        scope: input.scope,
        ownerUserId: actorUserId,
        spaceId,
      },
    );

    const scopes = input.scopes ?? [];
    this.db
      .insert(mcpOAuthStates)
      .values({
        state,
        userId: actorUserId,
        spaceId,
        scope: input.scope,
        provider,
        serverUrl: input.serverUrl,
        label,
        authorizationEndpoint: input.authorizationEndpoint,
        tokenEndpoint: input.tokenEndpoint,
        clientId: input.clientId,
        redirectUri,
        scopesJson: JSON.stringify(scopes),
        credentialId: input.credentialId ?? null,
        returnUrl: input.returnUrl ?? null,
        secretCiphertext: encryptedSecret.ciphertext,
        secretIv: encryptedSecret.iv,
        secretAuthTag: encryptedSecret.authTag,
        expiresAtMs,
        consumedAtMs: null,
        createdAtMs: now,
      })
      .run();

    const authorizeTarget = new URL(input.authorizationEndpoint);
    authorizeTarget.searchParams.set('response_type', 'code');
    authorizeTarget.searchParams.set('client_id', input.clientId);
    authorizeTarget.searchParams.set('redirect_uri', redirectUri);
    authorizeTarget.searchParams.set('state', state);
    authorizeTarget.searchParams.set('code_challenge', codeChallenge);
    authorizeTarget.searchParams.set('code_challenge_method', 'S256');
    authorizeTarget.searchParams.set('resource', input.serverUrl);
    if (scopes.length > 0) {
      authorizeTarget.searchParams.set('scope', scopes.join(' '));
    }

    return {
      state,
      authorizeUrl: authorizeTarget.toString(),
      redirectUri,
      provider,
      scope: input.scope,
      spaceId,
      expiresAtMs,
    };
  }

  async handleCallback(input: {
    state?: string;
    code?: string;
    error?: string;
    errorDescription?: string;
  }): Promise<{
    state: string;
    serverUrl: string;
    returnUrl: string | null;
    credential: CredentialPublicMeta;
  }> {
    if (!input.state) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Missing MCP OAuth state parameter',
      });
    }

    const row = this.db
      .select()
      .from(mcpOAuthStates)
      .where(eq(mcpOAuthStates.state, input.state))
      .get();

    const now = Date.now();
    if (!row || row.consumedAtMs !== null || row.expiresAtMs <= now) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'MCP OAuth state is missing, expired, or already consumed',
      });
    }

    // Atomic single-use claim prevents CSRF and replay races.
    const claimed = this.db
      .update(mcpOAuthStates)
      .set({ consumedAtMs: now })
      .where(and(eq(mcpOAuthStates.state, input.state), isNull(mcpOAuthStates.consumedAtMs)))
      .run();

    if (claimed.changes !== 1) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'MCP OAuth state already consumed',
      });
    }

    if (input.error) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: `Upstream MCP OAuth error: ${input.errorDescription || input.error}`,
      });
    }

    if (!input.code) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Missing MCP OAuth authorization code',
      });
    }

    const secret = decryptCredentialPayload<EncryptedMcpOAuthStateSecret>(
      this.config.credentialsMasterKey,
      {
        ciphertext: row.secretCiphertext,
        iv: row.secretIv,
        authTag: row.secretAuthTag,
      },
      {
        credentialId: row.state,
        scope: row.scope,
        ownerUserId: row.userId,
        spaceId: row.spaceId,
      },
    );

    const exchanged = await this.codeExchanger({
      tokenEndpoint: row.tokenEndpoint,
      code: input.code,
      redirectUri: row.redirectUri,
      clientId: row.clientId,
      clientSecret: secret.clientSecret,
      codeVerifier: secret.codeVerifier,
    });

    const commitMs = Date.now();
    const expiresAtMs =
      exchanged.expiresAtMs ??
      commitMs + (exchanged.expiresInSec && exchanged.expiresInSec > 0 ? exchanged.expiresInSec : 3600) * 1000;
    const storedScopes = exchanged.scopes ?? (JSON.parse(row.scopesJson) as string[]);

    const credential = this.credentials.upsertCredential(row.userId, {
      id: row.credentialId ?? undefined,
      scope: row.scope as CredentialScope,
      spaceId: row.spaceId,
      provider: row.provider,
      modelPattern: '*',
      authKind: 'oauth',
      label: row.label,
      secret: {
        accessToken: exchanged.accessToken,
        refreshToken: exchanged.refreshToken ?? '',
        expiresAtMs,
        tokenUrl: row.tokenEndpoint,
        clientId: row.clientId,
        ...(secret.clientSecret ? { clientSecret: secret.clientSecret } : {}),
        serverUrl: row.serverUrl,
        scopes: storedScopes,
      },
    });

    return {
      state: row.state,
      serverUrl: row.serverUrl,
      returnUrl: row.returnUrl,
      credential,
    };
  }
}

const SAFE_FORWARDED_HOST_RE = /^[A-Za-z0-9.\-:[\]]{1,255}$/;

function resolveRequestOrigin(
  url: string,
  headers: Record<string, string | undefined>,
  config: WisleCloudConfig,
): string {
  if (config.publicOrigin) {
    return new URL(config.publicOrigin).origin;
  }
  const requestOrigin = new URL(url).origin;
  if (!config.trustProxyHeaders) {
    return requestOrigin;
  }

  const fwdProto = headers['x-forwarded-proto']?.split(',')[0]?.trim().toLowerCase();
  const fwdHost = headers['x-forwarded-host']?.split(',')[0]?.trim();
  if (!fwdProto && !fwdHost) {
    return requestOrigin;
  }
  if ((fwdProto !== 'http' && fwdProto !== 'https') || !fwdHost || !SAFE_FORWARDED_HOST_RE.test(fwdHost)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid forwarded proxy headers',
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(`${fwdProto}://${fwdHost}`);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid forwarded origin URL',
    });
  }
  if (parsed.username !== '' || parsed.password !== '' || parsed.host !== fwdHost) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Untrusted forwarded proxy host',
    });
  }
  return parsed.origin;
}

export function createMcpOAuthRoutes(
  mcpOAuthService: McpOAuthService,
  requireAuth: MiddlewareHandler<AppEnv>,
  config?: WisleCloudConfig,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.post('/start', requireAuth, async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, StartMcpOAuthSchema);
    const spaceId =
      body.scope === 'space' ? (body.spaceId ?? auth.activeSpaceId) : null;
    const origin = config
      ? resolveRequestOrigin(
          c.req.url,
          {
            'x-forwarded-proto': c.req.header('x-forwarded-proto'),
            'x-forwarded-host': c.req.header('x-forwarded-host'),
          },
          config,
        )
      : new URL(c.req.url).origin;

    const started = mcpOAuthService.startMcpOAuth(auth.actorUserId, origin, {
      ...body,
      spaceId,
    });
    return okJson(c, started, 201);
  });

  router.get('/callback', async (c) => {
    const result = await mcpOAuthService.handleCallback({
      state: c.req.query('state'),
      code: c.req.query('code'),
      error: c.req.query('error'),
      errorDescription: c.req.query('error_description'),
    });

    const accept = (c.req.header('accept') || '').toLowerCase();
    const wantsHtml = accept.includes('text/html') && c.req.query('format') !== 'json';
    if (wantsHtml) {
      c.header('Cache-Control', 'no-store');
      c.header('X-Frame-Options', 'DENY');
      return c.html(
        `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8" /><title>MCP OAuth 已连接</title></head><body><h1>HTTP MCP 授权成功</h1><p>凭据 ID: ${escapeHtml(result.credential.id)} (${escapeHtml(result.credential.provider)})</p><p>您可以关闭此页面返回 Wisle。</p></body></html>`,
      );
    }

    return okJson(c, {
      credential: result.credential,
      credentialId: result.credential.id,
      provider: result.credential.provider,
      scope: result.credential.scope,
      spaceId: result.credential.spaceId,
      serverUrl: result.serverUrl,
      status: result.credential.status,
    });
  });

  return router;
}
