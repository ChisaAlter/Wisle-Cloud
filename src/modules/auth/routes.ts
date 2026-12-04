import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv, type AuthProvenance } from '../../shared/http.js';
import { isAllowlistedAdminSession, isRunnerSessionId } from '../admin/auth.js';
import { IdentityService, toUserSummary } from '../identity/service.js';
import {
  resolveExternalRequestOrigin,
  type ExternalOAuthService,
  type ExternalProviderSummary,
} from './external-oauth.js';
import { extractBearerToken } from './middleware.js';
import {
  normalizeAllowedRedirectUri,
  PASSWORD_PROVENANCE,
  type AuthService,
} from './service.js';

const AVATAR_MAX_BYTES = 1_048_576;
const SAFE_AVATAR_NAME_RE = /^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp)$/;

const UpdateMeSchema = z.object({
  displayName: z.string().trim().min(1).max(80).optional(),
  avatarUrl: z.null().optional(),
});

const ChangePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(256).optional(),
  newPassword: z.string().min(8).max(256),
});

function detectAvatarFormat(bytes: Buffer): { ext: 'png' | 'jpg' | 'webp'; mime: string } | null {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return { ext: 'png', mime: 'image/png' };
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  if (
    bytes.length >= 12 &&
    bytes.subarray(0, 4).toString('ascii') === 'RIFF' &&
    bytes.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { ext: 'webp', mime: 'image/webp' };
  }
  return null;
}

function removeUserAvatarFiles(avatarRoot: string, userId: string): void {
  if (!existsSync(avatarRoot)) return;
  const rootPrefix = `${resolve(avatarRoot)}${sep}`;
  for (const entry of readdirSync(avatarRoot)) {
    if (!entry.startsWith(`${userId}_`)) continue;
    const candidate = resolve(avatarRoot, entry);
    if (!candidate.startsWith(rootPrefix)) continue;
    try {
      unlinkSync(candidate);
    } catch {
      // ignore locked/already-deleted file
    }
  }
}

function avatarMimeFromFilename(filename: string): string {
  switch (extname(filename).toLowerCase()) {
    case '.png':
      return 'image/png';
    case '.webp':
      return 'image/webp';
    case '.jpg':
    case '.jpeg':
      return 'image/jpeg';
    default:
      return 'application/octet-stream';
  }
}

const PKCE_CHALLENGE_RE = /^[A-Za-z0-9\-_]{43,128}$/;

const RegisterSchema = z.object({
  username: z.string().min(2).max(64),
  email: z.string().email(),
  password: z.string().min(8).max(256),
  displayName: z.string().min(1).max(100).optional(),
});

const LoginSchema = z.object({
  usernameOrEmail: z.string().min(1),
  password: z.string().min(1),
});

const AuthorizeSchema = z.object({
  clientId: z.string().min(1),
  redirectUri: z.string().min(1),
  codeChallenge: z.string().min(43).max(128),
  codeChallengeMethod: z.string().min(1),
  state: z.string().min(1),
  scope: z.string().optional(),
  usernameOrEmail: z.string().min(1).optional(),
  password: z.string().min(1).optional(),
});

const TokenExchangeSchema = z.discriminatedUnion('grantType', [
  z.object({
    grantType: z.literal('authorization_code'),
    code: z.string().min(1),
    redirectUri: z.string().min(1),
    clientId: z.string().min(1),
    codeVerifier: z.string().min(1),
  }),
  z.object({
    grantType: z.literal('refresh_token'),
    refreshToken: z.string().min(1),
  }),
]);

const GithubCallbackSchema = z.object({
  githubCode: z.string().min(1),
  clientId: z.string().min(1),
  redirectUri: z.string().min(1),
  codeChallenge: z.string().min(43).max(128),
  codeChallengeMethod: z.string().min(1),
  state: z.string().min(1),
});

const LogoutSchema = z.object({
  refreshToken: z.string().min(1).optional(),
});

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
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

function resolveRequestOrigin(c: Context<AppEnv>, config?: WisleCloudConfig): string {
  return config
    ? resolveExternalRequestOrigin(
        c.req.url,
        {
          'x-forwarded-proto': c.req.header('x-forwarded-proto'),
          'x-forwarded-host': c.req.header('x-forwarded-host'),
        },
        config,
      )
    : new URL(c.req.url).origin;
}

function validateAuthorizeRequest(
  params: {
    responseType?: string;
    clientId?: string;
    redirectUri?: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    state?: string;
    scope?: string;
  },
  allowedOrigin?: string,
) {
  const responseType = params.responseType || 'code';
  if (responseType !== 'code') {
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: `Unsupported response_type: ${responseType}`,
    });
  }
  if (!params.clientId || !params.state || !params.redirectUri) {
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: 'client_id, redirect_uri, and state are required',
    });
  }
  const normalizedRedirectUri = normalizeAllowedRedirectUri(params.redirectUri, allowedOrigin);
  if (!normalizedRedirectUri) {
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: `Disallowed redirect_uri: ${params.redirectUri}`,
    });
  }
  if (
    params.codeChallengeMethod !== 'S256' ||
    !params.codeChallenge ||
    !PKCE_CHALLENGE_RE.test(params.codeChallenge)
  ) {
    throw new AppError({
      code: 'AUTH_PKCE_INVALID',
      status: 400,
      message: 'Valid S256 code_challenge is required',
    });
  }
  return {
    clientId: params.clientId,
    redirectUri: normalizedRedirectUri,
    codeChallenge: params.codeChallenge,
    codeChallengeMethod: 'S256' as const,
    state: params.state,
    scope: params.scope || 'openid profile space:read space:write credentials:broker devices:tunnel',
  };
}

function renderAuthorizeHtml(input: {
  displayName: string;
  serverMode: string;
  actionPath: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  state: string;
  scope: string;
  providers: ExternalProviderSummary[];
  errorMessage?: string;
}): string {
  const errBanner = input.errorMessage
    ? `<div class="error" role="alert">${escapeHtml(input.errorMessage)}</div>`
    : '';
  const pkceQuery = new URLSearchParams({
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    code_challenge: input.codeChallenge,
    code_challenge_method: input.codeChallengeMethod,
    state: input.state,
    scope: input.scope,
  }).toString();
  const providerButtonsHtml =
    input.providers.length > 0
      ? `<div class="oauth-section" aria-label="第三方登录">
        ${input.providers
          .map((p) => {
            const href = `${p.startUrl}?${pkceQuery}`;
            return `<a class="oauth-btn" data-provider="${escapeHtml(p.id)}" data-kind="${escapeHtml(p.kind)}" href="${escapeHtml(href)}">使用 ${escapeHtml(p.name)} 登录</a>`;
          })
          .join('\n        ')}
      </div>
      <div class="divider"><span>或使用邮箱密码登录</span></div>`
      : '';
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(input.displayName)} — OAuth2 PKCE 授权</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px 16px; }
    .card { max-width: 420px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; }
    h1 { font-size: 18px; margin: 0 0 8px; }
    p { font-size: 13px; color: #94a3b8; margin: 0 0 16px; }
    label { display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }
    input[type="text"], input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; margin-bottom: 14px; }
    button { width: 100%; padding: 10px 14px; border: 0; border-radius: 8px; background: #3b82f6; color: #fff; font-weight: 600; cursor: pointer; }
    .oauth-section { display: flex; flex-direction: column; gap: 10px; margin-bottom: 16px; }
    .oauth-btn { display: block; text-align: center; text-decoration: none; padding: 10px 14px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-weight: 600; font-size: 14px; }
    .oauth-btn:hover { border-color: #60a5fa; background: #172554; }
    .divider { display: flex; align-items: center; text-align: center; color: #64748b; font-size: 12px; margin: 14px 0; }
    .divider::before, .divider::after { content: ''; flex: 1; border-bottom: 1px solid #334155; }
    .divider span { padding: 0 10px; }
    .meta { font-size: 12px; color: #94a3b8; background: #0f172a; padding: 10px; border-radius: 8px; margin-bottom: 16px; word-break: break-all; }
    .error { background: #7f1d1d; color: #fecaca; padding: 10px 12px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(input.displayName)}</h1>
    <p>授权客户端 <strong>${escapeHtml(input.clientId)}</strong> 登录（模式: ${escapeHtml(input.serverMode)}）</p>
    <div class="meta">回调地址: ${escapeHtml(input.redirectUri)}<br />权限范围: ${escapeHtml(input.scope)}</div>
    ${errBanner}
    ${providerButtonsHtml}
    <form method="POST" action="${escapeHtml(input.actionPath)}">
      <input type="hidden" name="client_id" value="${escapeHtml(input.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(input.redirectUri)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(input.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(input.codeChallengeMethod)}" />
      <input type="hidden" name="state" value="${escapeHtml(input.state)}" />
      <input type="hidden" name="scope" value="${escapeHtml(input.scope)}" />
      <label for="usernameOrEmail">用户名或邮箱</label>
      <input id="usernameOrEmail" name="usernameOrEmail" type="text" required autocomplete="username" />
      <label for="password">密码</label>
      <input id="password" name="password" type="password" required autocomplete="current-password" />
      <button type="submit">授权并继续</button>
    </form>
  </main>
</body>
</html>`;
}

function setAuthorizeSecurityHeaders(c: Context<AppEnv>): void {
  c.header('Cache-Control', 'no-store');
  c.header('Pragma', 'no-cache');
  c.header('X-Frame-Options', 'DENY');
  c.header(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
  );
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
  const parsed = await c.req.parseBody();
  return { isJson: false, data: parsed as Record<string, unknown> };
}

function mountPkceAuthorizePageRoutes(
  router: Hono<AppEnv>,
  authService: AuthService,
  basePath: '/auth/authorize',
  actionPath: string,
  externalOAuthService?: ExternalOAuthService,
  config?: WisleCloudConfig,
): void {
  router.get(basePath, (c) => {
    const origin = resolveRequestOrigin(c, config);
    const validated = validateAuthorizeRequest(
      {
        responseType: c.req.query('response_type') ?? c.req.query('responseType'),
        clientId: c.req.query('client_id') ?? c.req.query('clientId'),
        redirectUri: c.req.query('redirect_uri') ?? c.req.query('redirectUri'),
        codeChallenge: c.req.query('code_challenge') ?? c.req.query('codeChallenge'),
        codeChallengeMethod:
          c.req.query('code_challenge_method') ?? c.req.query('codeChallengeMethod') ?? 'S256',
        state: c.req.query('state'),
        scope: c.req.query('scope'),
      },
      origin,
    );

    const serverInfo = authService.getServerInfo();
    const providers = externalOAuthService?.listProviders() ?? [];
    setAuthorizeSecurityHeaders(c);
    return c.html(
      renderAuthorizeHtml({
        displayName: serverInfo.displayName,
        serverMode: serverInfo.serverMode,
        actionPath,
        providers,
        ...validated,
      }),
    );
  });

  router.post(basePath, async (c) => {
    const origin = resolveRequestOrigin(c, config);
    const { isJson, data } = await parseFormOrJsonBody(c);
    const validated = validateAuthorizeRequest(
      {
        responseType: pickString(data, 'response_type', 'responseType'),
        clientId: pickString(data, 'client_id', 'clientId'),
        redirectUri: pickString(data, 'redirect_uri', 'redirectUri'),
        codeChallenge: pickString(data, 'code_challenge', 'codeChallenge'),
        codeChallengeMethod:
          pickString(data, 'code_challenge_method', 'codeChallengeMethod') ?? 'S256',
        state: pickString(data, 'state'),
        scope: pickString(data, 'scope'),
      },
      origin,
    );

    let userId: string;
    let spaceId: string;
    let authProvenance: AuthProvenance = PASSWORD_PROVENANCE;

    try {
      const bearer = extractBearerToken(c.req.header('authorization'));
      if (bearer) {
        const verified = await authService.verifyBearerToken(bearer);
        userId = verified.actorUserId;
        spaceId = verified.activeSpaceId;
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
        const authed = await authService.authenticatePassword(usernameOrEmail, password);
        userId = authed.userId;
        spaceId = authed.spaceId;
        authProvenance = PASSWORD_PROVENANCE;
      }
    } catch (err) {
      if (!isJson && err instanceof AppError && (err.status === 401 || err.status === 403)) {
        const serverInfo = authService.getServerInfo();
        const providers = externalOAuthService?.listProviders() ?? [];
        setAuthorizeSecurityHeaders(c);
        return c.html(
          renderAuthorizeHtml({
            displayName: serverInfo.displayName,
            serverMode: serverInfo.serverMode,
            actionPath,
            providers,
            ...validated,
            errorMessage: err.message,
          }),
          err.status as 401 | 403,
        );
      }
      throw err;
    }

    const issued = authService.issuePkceCode({
      userId,
      spaceId,
      clientId: validated.clientId,
      redirectUri: validated.redirectUri,
      codeChallenge: validated.codeChallenge,
      codeChallengeMethod: validated.codeChallengeMethod,
      scope: validated.scope,
      state: validated.state,
      allowedOrigin: origin,
      authProvenance,
    });

    setAuthorizeSecurityHeaders(c);
    if (isJson || (c.req.header('accept') || '').includes('application/json')) {
      return okJson(c, issued);
    }
    return c.redirect(issued.redirectUrl, 302);
  });
}

export function createBrowserAuthRoutes(
  authService: AuthService,
  externalOAuthService?: ExternalOAuthService,
  config?: WisleCloudConfig,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  mountPkceAuthorizePageRoutes(
    router,
    authService,
    '/auth/authorize',
    '/auth/authorize',
    externalOAuthService,
    config,
  );
  return router;
}

export function createAuthRoutes(
  authService: AuthService,
  identityService: IdentityService,
  requireAuth: MiddlewareHandler<AppEnv>,
  externalOAuthService?: ExternalOAuthService,
  config?: WisleCloudConfig,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.get('/server-info', (c) => {
    return okJson(c, authService.getServerInfo());
  });

  router.get('/auth/providers', (c) => {
    return okJson(c, { providers: externalOAuthService?.listProviders() ?? [] });
  });

  router.post('/auth/register', async (c) => {
    const body = await parseJsonBody(c, RegisterSchema);
    const result = await authService.registerWithPassword(body);
    return okJson(c, result, 201);
  });

  router.post('/auth/login', async (c) => {
    const body = await parseJsonBody(c, LoginSchema);
    const result = await authService.loginWithPassword(body);
    return okJson(c, result);
  });

  mountPkceAuthorizePageRoutes(
    router,
    authService,
    '/auth/authorize',
    '/api/v1/auth/authorize',
    externalOAuthService,
    config,
  );

  router.get('/auth/external/:provider/start', async (c) => {
    if (!externalOAuthService) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 404,
        message: 'External OAuth providers are not configured on this server',
      });
    }
    const provider = c.req.param('provider');
    const origin = resolveRequestOrigin(c, config);

    const started = await externalOAuthService.startAuth(provider, origin, {
      clientId: c.req.query('client_id') ?? c.req.query('clientId'),
      redirectUri: c.req.query('redirect_uri') ?? c.req.query('redirectUri'),
      codeChallenge: c.req.query('code_challenge') ?? c.req.query('codeChallenge'),
      codeChallengeMethod:
        c.req.query('code_challenge_method') ?? c.req.query('codeChallengeMethod'),
      state: c.req.query('state'),
      scope: c.req.query('scope'),
    });

    const format = (c.req.query('format') ?? c.req.query('mode') ?? '').toLowerCase();
    const redirectParam = (c.req.query('redirect') ?? '').toLowerCase();
    const accept = (c.req.header('accept') || '').toLowerCase();
    const wantsRedirect =
      redirectParam === 'true' ||
      redirectParam === '1' ||
      format === 'redirect' ||
      (accept.includes('text/html') &&
        format !== 'json' &&
        !accept.includes('application/json') &&
        redirectParam !== 'false');

    if (wantsRedirect) {
      c.header('Cache-Control', 'no-store');
      return c.redirect(started.authorizeUrl, 302);
    }
    return okJson(c, started);
  });

  router.get('/auth/external/:provider/callback', async (c) => {
    if (!externalOAuthService) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 404,
        message: 'External OAuth providers are not configured on this server',
      });
    }
    const provider = c.req.param('provider');
    const origin = resolveRequestOrigin(c, config);
    const format = (c.req.query('format') ?? c.req.query('mode') ?? '').toLowerCase();
    const accept = (c.req.header('accept') || '').toLowerCase();
    const wantsJson =
      format === 'json' ||
      (accept.includes('application/json') && !accept.includes('text/html'));

    let result;
    try {
      result = await externalOAuthService.handleCallback(provider, {
        state: c.req.query('state'),
        code: c.req.query('code'),
        error: c.req.query('error'),
        errorDescription: c.req.query('error_description'),
        requestOrigin: origin,
      });
    } catch (err) {
      if (accept.includes('text/html') && !wantsJson && err instanceof AppError && err.status === 403) {
        c.header('Cache-Control', 'no-store');
        c.header('Pragma', 'no-cache');
        c.header('X-Frame-Options', 'DENY');
        c.header('Referrer-Policy', 'no-referrer');
        c.header(
          'Content-Security-Policy',
          "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        );
        return c.html(
          `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8" /><title>授权被拒绝</title></head><body><h1>联邦节点授权被拒绝</h1><p>${escapeHtml(err.message)}</p></body></html>`,
          403,
        );
      }
      throw err;
    }

    if (result.mode === 'pkce' || result.mode === 'oidc_federation') {
      if (wantsJson) {
        return okJson(c, result);
      }
      c.header('Cache-Control', 'no-store');
      return c.redirect(result.redirectUrl, 302);
    }

    if (accept.includes('text/html') && !wantsJson) {
      c.header('Cache-Control', 'no-store');
      c.header('X-Frame-Options', 'DENY');
      return c.html(
        `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8" /><title>登录成功</title></head><body><h1>第三方授权登录成功</h1><p>用户: ${escapeHtml(result.user.username)} (${escapeHtml(result.provider)})</p><p>您可以返回 Wisle 应用。</p></body></html>`,
      );
    }

    return okJson(c, result);
  });

  router.post('/auth/oauth/authorize', async (c) => {
    const body = await parseJsonBody(c, AuthorizeSchema);
    let userId: string;
    let spaceId: string;
    let authProvenance: AuthProvenance = PASSWORD_PROVENANCE;

    const bearer = extractBearerToken(c.req.header('authorization'));
    if (bearer) {
      const verified = await authService.verifyBearerToken(bearer);
      userId = verified.actorUserId;
      spaceId = verified.activeSpaceId;
      authProvenance = verified.authProvenance;
    } else if (body.usernameOrEmail && body.password) {
      const authed = await authService.authenticatePassword(body.usernameOrEmail, body.password);
      userId = authed.userId;
      spaceId = authed.spaceId;
      authProvenance = PASSWORD_PROVENANCE;
    } else {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'PKCE authorize requires Bearer session or usernameOrEmail/password credentials',
      });
    }

    const origin = resolveRequestOrigin(c, config);
    const issued = authService.issuePkceCode({
      userId,
      spaceId,
      clientId: body.clientId,
      redirectUri: body.redirectUri,
      codeChallenge: body.codeChallenge,
      codeChallengeMethod: body.codeChallengeMethod,
      scope: body.scope,
      state: body.state,
      allowedOrigin: origin,
      authProvenance,
    });
    return okJson(c, issued);
  });

  router.post('/auth/oauth/token', async (c) => {
    const origin = resolveRequestOrigin(c, config);
    const { data } = await parseFormOrJsonBody(c);
    const normalized = {
      grantType: pickString(data, 'grantType', 'grant_type'),
      code: pickString(data, 'code'),
      redirectUri: pickString(data, 'redirectUri', 'redirect_uri'),
      clientId: pickString(data, 'clientId', 'client_id'),
      codeVerifier: pickString(data, 'codeVerifier', 'code_verifier'),
      refreshToken: pickString(data, 'refreshToken', 'refresh_token'),
    };
    const body = TokenExchangeSchema.parse(normalized);
    if (body.grantType === 'authorization_code') {
      const tokens = await authService.exchangeAuthorizationCode({
        ...body,
        allowedOrigin: origin,
      });
      return okJson(c, tokens);
    }
    const idempotencyKey =
      c.req.header('idempotency-key') ??
      pickString(data, 'idempotencyKey', 'idempotency_key');
    const refreshed = await authService.refreshTokens(body.refreshToken, { idempotencyKey });
    return okJson(c, refreshed);
  });

  router.get('/auth/github/start', (c) => {
    const serverInfo = authService.getServerInfo();
    if (!serverInfo.authMethods.includes('github')) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'GitHub OAuth is disabled on this server',
      });
    }
    const state = c.req.query('state') || '';
    const rawRedirectUri = c.req.query('redirectUri');
    const candidateRedirectUri = rawRedirectUri === undefined ? 'wisle://auth/callback' : rawRedirectUri;
    const redirectUri = normalizeAllowedRedirectUri(candidateRedirectUri);
    if (!redirectUri) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: `Disallowed redirectUri: ${candidateRedirectUri}`,
      });
    }
    return okJson(c, {
      authorizeUrl: `https://github.com/login/oauth/authorize?state=${encodeURIComponent(state)}&redirect_uri=${encodeURIComponent(redirectUri)}`,
    });
  });

  router.post('/auth/github/callback', async (c) => {
    const body = await parseJsonBody(c, GithubCallbackSchema);
    const issued = await authService.loginWithGithubCallback(body);
    return okJson(c, issued);
  });

  router.get('/auth/me', requireAuth, (c) => {
    const auth = c.get('auth');
    const user = identityService.getUserById(auth.actorUserId);
    if (!user) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'User not found',
      });
    }
    const spacesList = identityService.listUserSpaces(auth.actorUserId);
    const activeSpace = spacesList.find((s) => s.id === auth.activeSpaceId) ?? spacesList[0] ?? null;
    return okJson(c, {
      user: toUserSummary(user),
      activeSpace,
      spaces: spacesList,
      isAdmin:
        auth.sessionKind === 'user' &&
        !isRunnerSessionId(auth.sessionId) &&
        isAllowlistedAdminSession(user, auth.authProvenance, config),
    });
  });

  const avatarRoot = resolve(config?.avatarStorageRoot ?? './data/avatars');

  router.patch('/auth/me', requireAuth, async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, UpdateMeSchema);
    if (body.avatarUrl === null) {
      removeUserAvatarFiles(avatarRoot, auth.actorUserId);
    }
    const user = identityService.updateUserProfile(auth.actorUserId, body);
    const spacesList = identityService.listUserSpaces(auth.actorUserId);
    return okJson(c, { user, spaces: spacesList });
  });

  router.post('/auth/me/avatar', requireAuth, async (c) => {
    const auth = c.get('auth');
    let bytes: Buffer | null = null;
    const contentType = c.req.header('content-type') || '';

    if (contentType.includes('multipart/form-data')) {
      const form = await c.req.formData().catch(() => null);
      const fileEntry = form?.get('file') ?? form?.get('avatar');
      if (fileEntry && typeof fileEntry === 'object' && 'arrayBuffer' in fileEntry) {
        const ab = await fileEntry.arrayBuffer();
        bytes = Buffer.from(ab);
      }
    } else {
      const json = await c.req.json().catch(() => null);
      const raw =
        json && typeof json === 'object'
          ? (typeof (json as { dataUrl?: unknown }).dataUrl === 'string'
              ? (json as { dataUrl: string }).dataUrl
              : typeof (json as { contentBase64?: unknown }).contentBase64 === 'string'
                ? (json as { contentBase64: string }).contentBase64
                : '')
          : '';
      if (raw) {
        if (raw.length > 2_000_000) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: 'Avatar payload too large',
          });
        }
        const dataUrlMatch = /^data:[^;]+;base64,(.+)$/i.exec(raw.trim());
        const b64 = (dataUrlMatch ? dataUrlMatch[1] : undefined) ?? raw.trim();
        bytes = Buffer.from(b64, 'base64');
      }
    }

    if (!bytes || bytes.length === 0) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Avatar image payload is required',
      });
    }
    if (bytes.length > AVATAR_MAX_BYTES) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Avatar image must not exceed 1 MiB',
      });
    }

    const fmt = detectAvatarFormat(bytes);
    if (!fmt) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Avatar must be a valid PNG, JPEG, or WebP image',
      });
    }

    mkdirSync(avatarRoot, { recursive: true });
    removeUserAvatarFiles(avatarRoot, auth.actorUserId);
    const filename = `${auth.actorUserId}_${randomBytes(6).toString('hex')}.${fmt.ext}`;
    const targetPath = resolve(avatarRoot, filename);
    writeFileSync(targetPath, bytes);

    const avatarUrl = `/api/v1/auth/avatars/${filename}`;
    const user = identityService.updateUserProfile(auth.actorUserId, { avatarUrl });
    return okJson(c, { user, avatarUrl }, 201);
  });

  router.get('/auth/avatars/:filename', (c) => {
    const filename = c.req.param('filename');
    if (!SAFE_AVATAR_NAME_RE.test(filename)) {
      return c.json({ ok: false, error: { code: 'AVATAR_NOT_FOUND', message: 'Avatar not found' } }, 404);
    }
    const targetPath = resolve(avatarRoot, filename);
    const rootPrefix = `${resolve(avatarRoot)}${sep}`;
    if (!targetPath.startsWith(rootPrefix) || !existsSync(targetPath)) {
      return c.json({ ok: false, error: { code: 'AVATAR_NOT_FOUND', message: 'Avatar not found' } }, 404);
    }
    const data = readFileSync(targetPath);
    return new Response(data, {
      status: 200,
      headers: {
        'Content-Type': avatarMimeFromFilename(filename),
        'Cache-Control': 'public, max-age=31536000, immutable',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  });

  router.post('/auth/password', requireAuth, async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, ChangePasswordSchema);
    await authService.changePassword(auth.actorUserId, body);
    return okJson(c, { changed: true });
  });

  router.post('/auth/logout', async (c) => {
    const token = extractBearerToken(c.req.header('authorization'));
    if (!token) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Missing Authorization Bearer token',
      });
    }
    const verified = await authService.verifyLogoutBearerToken(token);
    const rawText = await c.req.text();
    let parsedRaw: unknown = {};
    if (rawText.trim()) {
      try {
        parsedRaw = JSON.parse(rawText);
      } catch {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Malformed JSON body',
        });
      }
    }
    const body = LogoutSchema.parse(parsedRaw);
    await authService.logout(verified.sessionId, body.refreshToken, verified.actorUserId);
    return okJson(c, { loggedOut: true });
  });

  return router;
}
