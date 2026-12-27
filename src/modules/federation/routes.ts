import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import {
  applyRetryAfterHeader,
  okJson,
  parseJsonBody,
  type AppEnv,
  type AuthProvenance,
} from '../../shared/http.js';
import {
  createRateLimitError,
  RATE_LIMIT_RULES,
  resolveClientSource,
  type FixedWindowRateLimiter,
} from '../../shared/rate-limit.js';
import { isRunnerSessionId } from '../admin/auth.js';
import {
  resolveExternalRequestOrigin,
  type ExternalOAuthService,
  type ExternalProviderSummary,
} from '../auth/external-oauth.js';
import { extractBearerToken } from '../auth/middleware.js';
import { PASSWORD_PROVENANCE, type AuthService } from '../auth/service.js';
import type { FederationService, ValidatedOidcAuthorizeRequest } from './service.js';

const CreateLinkedServerSchema = z.object({
  name: z.string().trim().min(1).max(80),
  serverOrigin: z.string().min(1).max(512),
  serverId: z.string().trim().min(1).max(128).nullable().optional(),
  oidcProviderId: z.string().trim().min(1).max(64).optional(),
  allowAnyWisleUser: z.boolean().optional(),
});

const UpdateLinkedServerSchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  serverId: z.string().trim().min(1).max(128).nullable().optional(),
  allowAnyWisleUser: z.boolean().optional(),
});

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function setSecurityHeaders(c: Context<AppEnv>): void {
  c.header('Cache-Control', 'no-store');
  c.header('Pragma', 'no-cache');
  c.header('X-Frame-Options', 'DENY');
  c.header('Referrer-Policy', 'no-referrer');
  c.header(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  );
}

function resolveOrigin(c: Context<AppEnv>, config: WisleCloudConfig): string {
  return resolveExternalRequestOrigin(
    c.req.url,
    {
      'x-forwarded-proto': c.req.header('x-forwarded-proto'),
      'x-forwarded-host': c.req.header('x-forwarded-host'),
    },
    config,
  );
}

function assertNotRunnerSession(c: Context<AppEnv>): string {
  const auth = c.get('auth');
  if (isRunnerSessionId(auth.sessionId) || auth.sessionKind === 'runner') {
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 403,
      message: 'Runner control tokens cannot access linked servers or OIDC authorization',
    });
  }
  return auth.actorUserId;
}

function pickString(obj: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.length > 0) {
      return val;
    }
  }
  return undefined;
}

async function parseFormOrJsonBody(c: Context<AppEnv>): Promise<{
  isJson: boolean;
  data: Record<string, unknown>;
}> {
  const contentType = (c.req.header('content-type') || '').toLowerCase();
  if (contentType.includes('application/json')) {
    const raw = (await c.req.json()) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'JSON body must be an object',
      });
    }
    return { isJson: true, data: raw as Record<string, unknown> };
  }
  const text = await c.req.text();
  if (contentType.includes('application/x-www-form-urlencoded') || text.includes('=')) {
    const params = new URLSearchParams(text);
    const out: Record<string, unknown> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return { isJson: false, data: out };
  }
  return { isJson: false, data: {} };
}

function parseBasicClientCredentials(authHeader: string | undefined): {
  clientId?: string;
  clientSecret?: string;
} {
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return {};
  }
  const raw = Buffer.from(authHeader.slice('Basic '.length).trim(), 'base64').toString('utf8');
  const sep = raw.indexOf(':');
  if (sep <= 0) {
    return {};
  }
  try {
    return {
      clientId: decodeURIComponent(raw.slice(0, sep)),
      clientSecret: decodeURIComponent(raw.slice(sep + 1)),
    };
  } catch {
    return {
      clientId: raw.slice(0, sep),
      clientSecret: raw.slice(sep + 1),
    };
  }
}

function renderOidcAuthorizeHtml(input: {
  displayName: string;
  validated: ValidatedOidcAuthorizeRequest;
  providers: ExternalProviderSummary[];
  passwordEnabled: boolean;
  errorMessage?: string;
}): string {
  const errBanner = input.errorMessage
    ? `<div class="error" role="alert">${escapeHtml(input.errorMessage)}</div>`
    : '';
  const policyText = input.validated.server.allowAnyWisleUser
    ? '允许任何 Wisle 账号登录此自建节点'
    : '仅限该节点登记账号本人登录';

  const oidcQuery = new URLSearchParams({
    response_type: 'code',
    client_id: input.validated.clientId,
    redirect_uri: input.validated.redirectUri,
    code_challenge: input.validated.codeChallenge,
    code_challenge_method: input.validated.codeChallengeMethod,
    state: input.validated.state,
    nonce: input.validated.nonce,
    scope: input.validated.scope,
  }).toString();

  const providerButtonsHtml =
    input.providers.length > 0
      ? `<div class="oauth-section" aria-label="第三方登录">
        ${input.providers
          .map((p) => {
            const href = `/oidc/external/${encodeURIComponent(p.id)}/start?${oidcQuery}`;
            return `<a class="oauth-btn" data-provider="${escapeHtml(p.id)}" data-kind="${escapeHtml(p.kind)}" href="${escapeHtml(href)}">使用 ${escapeHtml(p.name)} 登录并授权</a>`;
          })
          .join('\n        ')}
      </div>`
      : '';

  const dividerHtml =
    input.providers.length > 0 && input.passwordEnabled
      ? '<div class="divider"><span>或使用账号密码登录</span></div>'
      : '';

  const passwordFormHtml = input.passwordEnabled
    ? `<form method="POST" action="/oidc/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(input.validated.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(input.validated.redirectUri)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(input.validated.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(input.validated.codeChallengeMethod)}" />
      <input type="hidden" name="state" value="${escapeHtml(input.validated.state)}" />
      <input type="hidden" name="nonce" value="${escapeHtml(input.validated.nonce)}" />
      <input type="hidden" name="scope" value="${escapeHtml(input.validated.scope)}" />
      <label for="usernameOrEmail">Wisle 用户名或邮箱</label>
      <input id="usernameOrEmail" name="usernameOrEmail" type="text" required autocomplete="username" />
      <label for="password">密码</label>
      <input id="password" name="password" type="password" required autocomplete="current-password" />
      <button type="submit">确认授权并返回节点</button>
    </form>`
    : '';

  const unavailableBannerHtml =
    input.providers.length === 0 && !input.passwordEnabled
      ? '<div class="notice">当前服务端已禁用账号密码登录，且尚未配置可用的外部 OAuth 登录提供方，请使用已登录会话的 Bearer Token 调用接口或联系管理员配置。</div>'
      : '';

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(input.displayName)} — 联邦节点授权登录</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px 16px; }
    .card { max-width: 440px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; }
    h1 { font-size: 18px; margin: 0 0 8px; }
    p { font-size: 13px; color: #94a3b8; margin: 0 0 16px; }
    .meta { font-size: 12px; color: #cbd5e1; background: #0f172a; padding: 12px; border-radius: 8px; margin-bottom: 16px; word-break: break-all; line-height: 1.6; }
    label { display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }
    input[type="text"], input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; margin-bottom: 14px; }
    button { width: 100%; padding: 10px 14px; border: 0; border-radius: 8px; background: #3b82f6; color: #fff; font-weight: 600; cursor: pointer; }
    .oauth-section { display: flex; flex-direction: column; gap: 10px; margin-bottom: 16px; }
    .oauth-btn { display: block; text-align: center; text-decoration: none; padding: 10px 14px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-weight: 600; font-size: 14px; }
    .oauth-btn:hover { border-color: #60a5fa; background: #172554; }
    .divider { display: flex; align-items: center; text-align: center; color: #64748b; font-size: 12px; margin: 14px 0; }
    .divider::before, .divider::after { content: ''; flex: 1; border-bottom: 1px solid #334155; }
    .divider span { padding: 0 10px; }
    .notice { background: #1e3a8a; color: #dbeafe; padding: 12px; border-radius: 8px; font-size: 13px; line-height: 1.5; }
    .error { background: #7f1d1d; color: #fecaca; padding: 10px 12px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(input.displayName)}</h1>
    <p>将你的 Wisle 账号身份授权给自建节点 <strong>${escapeHtml(input.validated.server.name)}</strong></p>
    <div class="meta">
      目标节点地址: ${escapeHtml(input.validated.server.serverOrigin)}<br />
      回调地址: ${escapeHtml(input.validated.redirectUri)}<br />
      访问策略: ${escapeHtml(policyText)}<br />
      授权范围: ${escapeHtml(input.validated.scope)}
    </div>
    ${errBanner}
    ${providerButtonsHtml}
    ${dividerHtml}
    ${passwordFormHtml}
    ${unavailableBannerHtml}
  </main>
</body>
</html>`;
}

export function createLinkedServersRoutes(
  federation: FederationService,
  requireAuth: MiddlewareHandler<AppEnv>,
  config: WisleCloudConfig,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.use('*', requireAuth);

  router.get('/', (c) => {
    const userId = assertNotRunnerSession(c);
    const oidcIssuer = resolveOrigin(c, config);
    return okJson(c, {
      enabled: config.oidcIdpEnabled,
      oidcIssuer,
      servers: federation.listLinkedServers(userId),
    });
  });

  router.post('/', async (c) => {
    const userId = assertNotRunnerSession(c);
    const body = await parseJsonBody(c, CreateLinkedServerSchema);
    const oidcIssuer = resolveOrigin(c, config);
    const created = federation.createLinkedServer(userId, body, oidcIssuer);
    return okJson(c, created, 201);
  });

  router.patch('/:id', async (c) => {
    const userId = assertNotRunnerSession(c);
    const id = c.req.param('id');
    const body = await parseJsonBody(c, UpdateLinkedServerSchema);
    const server = federation.updateLinkedServer(userId, id, body);
    return okJson(c, { server });
  });

  router.post('/:id/rotate-secret', (c) => {
    const userId = assertNotRunnerSession(c);
    const id = c.req.param('id');
    const oidcIssuer = resolveOrigin(c, config);
    const rotated = federation.rotateLinkedServerSecret(userId, id, oidcIssuer);
    return okJson(c, rotated);
  });

  router.delete('/:id', (c) => {
    const userId = assertNotRunnerSession(c);
    const id = c.req.param('id');
    const result = federation.deleteLinkedServer(userId, id);
    return okJson(c, result);
  });

  return router;
}

export function createFederationWellKnownRoutes(
  federation: FederationService,
  authService: AuthService,
  config: WisleCloudConfig,
  externalOAuthService?: ExternalOAuthService,
  options?: { rateLimiter?: FixedWindowRateLimiter },
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const passwordEnabled = config.authMethods.includes('password');

  router.get('/.well-known/openid-configuration', (c) => {
    federation.assertIdpEnabled();
    const issuer = resolveOrigin(c, config);
    c.header('Cache-Control', 'public, max-age=300');
    return c.json({
      issuer,
      authorization_endpoint: `${issuer}/oidc/authorize`,
      token_endpoint: `${issuer}/oidc/token`,
      userinfo_endpoint: `${issuer}/oidc/userinfo`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      claims_supported: ['sub', 'email', 'email_verified', 'preferred_username', 'name', 'picture'],
    });
  });

  router.get('/.well-known/jwks.json', async (c) => {
    const jwks = await federation.getJwksDocument();
    c.header('Cache-Control', 'public, max-age=300');
    return c.json(jwks);
  });

  router.get('/oidc/authorize', (c) => {
    const validated = federation.validateOidcAuthorizeRequest({
      responseType: c.req.query('response_type') ?? c.req.query('responseType'),
      clientId: c.req.query('client_id') ?? c.req.query('clientId'),
      redirectUri: c.req.query('redirect_uri') ?? c.req.query('redirectUri'),
      codeChallenge: c.req.query('code_challenge') ?? c.req.query('codeChallenge'),
      codeChallengeMethod:
        c.req.query('code_challenge_method') ?? c.req.query('codeChallengeMethod') ?? 'S256',
      state: c.req.query('state'),
      nonce: c.req.query('nonce'),
      scope: c.req.query('scope'),
    });

    setSecurityHeaders(c);
    return c.html(
      renderOidcAuthorizeHtml({
        displayName: config.displayName,
        validated,
        providers: externalOAuthService?.listProviders() ?? [],
        passwordEnabled,
      }),
    );
  });

  router.get('/oidc/external/:provider/start', async (c) => {
    if (!externalOAuthService) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 404,
        message: 'External OAuth providers are not configured on this server',
      });
    }
    const provider = c.req.param('provider');
    const validated = federation.validateOidcAuthorizeRequest({
      responseType: c.req.query('response_type') ?? c.req.query('responseType'),
      clientId: c.req.query('client_id') ?? c.req.query('clientId'),
      redirectUri: c.req.query('redirect_uri') ?? c.req.query('redirectUri'),
      codeChallenge: c.req.query('code_challenge') ?? c.req.query('codeChallenge'),
      codeChallengeMethod:
        c.req.query('code_challenge_method') ?? c.req.query('codeChallengeMethod') ?? 'S256',
      state: c.req.query('state'),
      nonce: c.req.query('nonce'),
      scope: c.req.query('scope'),
    });

    const origin = resolveOrigin(c, config);
    const started = await externalOAuthService.startFederationOidcAuth(provider, origin, {
      clientId: validated.clientId,
      redirectUri: validated.redirectUri,
      codeChallenge: validated.codeChallenge,
      codeChallengeMethod: validated.codeChallengeMethod,
      state: validated.state,
      nonce: validated.nonce,
      scope: validated.scope,
    });

    c.header('Cache-Control', 'no-store');
    c.header('Pragma', 'no-cache');
    c.header('Referrer-Policy', 'no-referrer');

    const format = (c.req.query('format') ?? c.req.query('mode') ?? '').toLowerCase();
    const redirectParam = (c.req.query('redirect') ?? '').toLowerCase();
    const accept = (c.req.header('accept') || '').toLowerCase();
    const wantsJson =
      format === 'json' ||
      redirectParam === 'false' ||
      redirectParam === '0' ||
      (accept.includes('application/json') &&
        !accept.includes('text/html') &&
        redirectParam !== 'true' &&
        redirectParam !== '1' &&
        format !== 'redirect');

    if (wantsJson) {
      return okJson(c, started);
    }
    return c.redirect(started.authorizeUrl, 302);
  });

  router.post('/oidc/authorize', async (c) => {
    federation.assertIdpEnabled();
    const { isJson, data } = await parseFormOrJsonBody(c);
    const validated = federation.validateOidcAuthorizeRequest({
      responseType: pickString(data, 'response_type', 'responseType') ?? 'code',
      clientId: pickString(data, 'client_id', 'clientId'),
      redirectUri: pickString(data, 'redirect_uri', 'redirectUri'),
      codeChallenge: pickString(data, 'code_challenge', 'codeChallenge'),
      codeChallengeMethod:
        pickString(data, 'code_challenge_method', 'codeChallengeMethod') ?? 'S256',
      state: pickString(data, 'state'),
      nonce: pickString(data, 'nonce'),
      scope: pickString(data, 'scope'),
    });

    let issued: { code: string; state: string; redirectUrl: string; expiresAtMs: number };
    try {
      let userId: string;
      let authProvenance: AuthProvenance = PASSWORD_PROVENANCE;
      const bearer = extractBearerToken(c.req.header('authorization'));
      if (bearer) {
        const verified = await authService.verifyBearerToken(bearer, { allowRunner: false });
        if (isRunnerSessionId(verified.sessionId) || verified.sessionKind !== 'user') {
          throw new AppError({
            code: 'AUTH_FORBIDDEN',
            status: 403,
            message: 'Runner control tokens cannot authorize OIDC federation flows',
          });
        }
        userId = verified.actorUserId;
        authProvenance = verified.authProvenance;
      } else {
        const usernameOrEmail = pickString(data, 'usernameOrEmail', 'username', 'email');
        const password = pickString(data, 'password');
        if (!usernameOrEmail || !password) {
          throw new AppError({
            code: 'AUTH_INVALID_CREDENTIALS',
            status: 401,
            message: 'Username/email and password are required',
          });
        }
        const authed = await authService.authenticatePassword(
          usernameOrEmail,
          password,
          resolveClientSource(c, config, options?.rateLimiter),
        );
        userId = authed.userId;
        authProvenance = PASSWORD_PROVENANCE;
      }
      issued = federation.issueOidcAuthorizationCode(validated, userId, authProvenance);
    } catch (err) {
      if (
        !isJson &&
        err instanceof AppError &&
        (err.status === 401 || err.status === 403 || err.status === 429)
      ) {
        setSecurityHeaders(c);
        applyRetryAfterHeader(c, err);
        return c.html(
          renderOidcAuthorizeHtml({
            displayName: config.displayName,
            validated,
            providers: externalOAuthService?.listProviders() ?? [],
            passwordEnabled,
            errorMessage: err.message,
          }),
          err.status as 401 | 403 | 429,
        );
      }
      throw err;
    }

    setSecurityHeaders(c);
    if (isJson || (c.req.header('accept') || '').includes('application/json')) {
      return okJson(c, issued);
    }
    return c.redirect(issued.redirectUrl, 302);
  });

  router.post('/oidc/token', async (c) => {
    const clientSource = resolveClientSource(c, config, options?.rateLimiter);
    if (clientSource.kind === 'ip' && options?.rateLimiter) {
      const sourceCheck = options.rateLimiter.consume({
        key: `oidc_token:src:${clientSource.key}`,
        limit: RATE_LIMIT_RULES.oidcTokenSource.limit,
        windowMs: RATE_LIMIT_RULES.oidcTokenSource.windowMs,
        scope: 'oidc_token',
      });
      if (!sourceCheck.allowed) {
        throw createRateLimitError(sourceCheck.retryAfterSec, sourceCheck.scope);
      }
    }

    const issuer = resolveOrigin(c, config);
    const { data } = await parseFormOrJsonBody(c);
    const basic = parseBasicClientCredentials(c.req.header('authorization'));
    c.header('Cache-Control', 'no-store');
    c.header('Pragma', 'no-cache');

    try {
      const tokens = await federation.exchangeOidcAuthorizationCode(
        {
          grantType: pickString(data, 'grant_type', 'grantType'),
          code: pickString(data, 'code'),
          redirectUri: pickString(data, 'redirect_uri', 'redirectUri'),
          clientId: pickString(data, 'client_id', 'clientId') ?? basic.clientId,
          clientSecret: pickString(data, 'client_secret', 'clientSecret') ?? basic.clientSecret,
          codeVerifier: pickString(data, 'code_verifier', 'codeVerifier'),
        },
        issuer,
      );
      return c.json(tokens, 200);
    } catch (err) {
      if (err instanceof AppError) {
        const oauthError =
          err.code === 'AUTH_INVALID_CREDENTIALS' ? 'invalid_client' : 'invalid_grant';
        return c.json(
          {
            error: oauthError,
            error_description: err.message,
          },
          err.status as 400 | 401 | 403 | 404,
        );
      }
      throw err;
    }
  });

  router.get('/oidc/userinfo', async (c) => {
    const issuer = resolveOrigin(c, config);
    const token = extractBearerToken(c.req.header('authorization'));
    if (!token) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Missing Bearer OIDC access token',
      });
    }
    const claims = await federation.resolveUserInfoFromToken(token, issuer);
    c.header('Cache-Control', 'no-store');
    c.header('Pragma', 'no-cache');
    return c.json(claims, 200);
  });

  return router;
}
