import { createHash, timingSafeEqual } from 'node:crypto';
import type { MiddlewareHandler } from 'hono';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import type { AppEnv, AuthProvenance } from '../../shared/http.js';
import {
  createRateLimitError,
  RATE_LIMIT_RULES,
  resolveClientSource,
  type FixedWindowRateLimiter,
} from '../../shared/rate-limit.js';
import { extractBearerToken } from '../auth/middleware.js';
import { isRunnerSessionId, type AuthService } from '../auth/service.js';
import type { IdentityService } from '../identity/service.js';
import type { AdminActor } from './types.js';

const NOREPLY_EMAIL_SUFFIX = '@users.noreply.wisle.local';

export { isRunnerSessionId };

export interface AdminAuthDeps {
  config?: WisleCloudConfig;
  authService?: AuthService;
  identityService?: IdentityService;
  rateLimiter?: FixedWindowRateLimiter;
}

export function normalizeAdminIdentity(value: string | undefined | null): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

export function isAdminAllowlistConfigured(config?: WisleCloudConfig): boolean {
  return Boolean(
    (config?.adminUserIds?.length ?? 0) > 0 ||
      (config?.adminExternalSubjects?.length ?? 0) > 0 ||
      (config?.adminEmails?.length ?? 0) > 0,
  );
}

export function hasAnyAdminAuthConfigured(config?: WisleCloudConfig): boolean {
  return Boolean(config?.adminApiToken?.trim() || isAdminAllowlistConfigured(config));
}

export function safeTokenEquals(expected: string, provided: string): boolean {
  const expectedDigest = createHash('sha256').update(expected, 'utf8').digest();
  const providedDigest = createHash('sha256').update(provided, 'utf8').digest();
  return timingSafeEqual(expectedDigest, providedDigest);
}

export function isAllowlistedAdminSession(
  user:
    | {
        id?: string | null;
      }
    | null
    | undefined,
  provenance: AuthProvenance | null | undefined,
  config?: WisleCloudConfig,
): boolean {
  if (!user || !config || !provenance || provenance.method === 'runner') {
    return false;
  }

  const userId = typeof user.id === 'string' ? user.id.trim() : '';
  if (userId && (config.adminUserIds?.includes(userId) ?? false)) {
    return true;
  }

  if (provenance.method !== 'external_oauth') {
    return false;
  }

  const pid = normalizeAdminIdentity(provenance.providerId);
  const sub =
    typeof provenance.externalSubject === 'string' ? provenance.externalSubject.trim() : '';
  if ((config.adminExternalSubjects?.length ?? 0) > 0 && pid && sub) {
    if (config.adminExternalSubjects.includes(`${pid}:${sub}`)) {
      return true;
    }
  }

  if ((config.adminEmails?.length ?? 0) > 0) {
    const extEmail = normalizeAdminIdentity(provenance.verifiedEmail);
    if (extEmail && !extEmail.endsWith(NOREPLY_EMAIL_SUFFIX) && config.adminEmails.includes(extEmail)) {
      return true;
    }
  }

  return false;
}

function isJwtShape(token: string): boolean {
  const parts = token.split('.');
  return parts.length === 3 && parts.every((part) => part.length > 0);
}

function resolveUserAdminLabel(user: { email: string; username: string }): string {
  const email = normalizeAdminIdentity(user.email);
  if (email && !email.endsWith(NOREPLY_EMAIL_SUFFIX)) {
    return email;
  }
  return normalizeAdminIdentity(user.username) || user.username;
}

/**
 * Dual-track administrator authentication middleware.
 * Supports X-Wisle-Admin-Token / Bearer <adminApiToken> and trusted allowlisted user JWTs
 * while preserving fail-closed 403 AUTH_FORBIDDEN semantics for unconfigured, forged,
 * runner-session, or non-admin credentials.
 */
export function createRequireAdminMiddleware(deps: AdminAuthDeps): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const config = deps.config;
    if (!hasAnyAdminAuthConfigured(config)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Admin authentication is not configured',
      });
    }

    const configuredToken = config?.adminApiToken?.trim();
    const rawHeaderToken = c.req.header('x-wisle-admin-token');
    const bearerToken =
      rawHeaderToken === undefined ? extractBearerToken(c.req.header('authorization')) : null;

    if (rawHeaderToken === undefined && !bearerToken) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Invalid or missing admin API token',
      });
    }

    const clientSource = config
      ? resolveClientSource(c, config, deps.rateLimiter)
      : ({ kind: 'indistinguishable', reason: 'missing_remote' } as const);
    const adminRateLimitKey =
      clientSource.kind === 'ip' ? `admin_auth:src:${clientSource.key}` : null;

    if (adminRateLimitKey && deps.rateLimiter) {
      const peek = deps.rateLimiter.check({
        key: adminRateLimitKey,
        limit: RATE_LIMIT_RULES.adminAuthSource.limit,
        windowMs: RATE_LIMIT_RULES.adminAuthSource.windowMs,
        scope: 'admin_auth',
      });
      if (!peek.allowed) {
        throw createRateLimitError(peek.retryAfterSec, peek.scope);
      }
    }

    const recordFailure = () => {
      if (adminRateLimitKey && deps.rateLimiter) {
        deps.rateLimiter.record({
          key: adminRateLimitKey,
          limit: RATE_LIMIT_RULES.adminAuthSource.limit,
          windowMs: RATE_LIMIT_RULES.adminAuthSource.windowMs,
        });
      }
    };

    if (rawHeaderToken !== undefined) {
      const candidate = rawHeaderToken.trim();
      if (!configuredToken || !candidate || !safeTokenEquals(configuredToken, candidate)) {
        recordFailure();
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Invalid or missing admin API token',
        });
      }
      const actor: AdminActor = { kind: 'admin_token', label: 'admin_token' };
      c.set('adminActor', actor);
      await next();
      return;
    }

    if (!bearerToken) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Invalid or missing admin API token',
      });
    }

    if (configuredToken && safeTokenEquals(configuredToken, bearerToken)) {
      const actor: AdminActor = { kind: 'admin_token', label: 'admin_token' };
      c.set('adminActor', actor);
      await next();
      return;
    }

    if (!isAdminAllowlistConfigured(config) || !deps.authService || !deps.identityService) {
      recordFailure();
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Invalid or missing admin API token',
      });
    }

    if (!isJwtShape(bearerToken)) {
      recordFailure();
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Invalid or missing admin API token',
      });
    }

    let verified: Awaited<ReturnType<AuthService['verifyBearerToken']>>;
    try {
      verified = await deps.authService.verifyBearerToken(bearerToken, { allowRunner: false });
    } catch (err) {
      if (err instanceof AppError) {
        const reason =
          err.details && typeof err.details === 'object'
            ? (err.details as { reason?: unknown }).reason
            : undefined;
        if (err.code === 'AUTH_TOKEN_EXPIRED' || reason === 'session_revoked') {
          throw err;
        }
        if (err.status === 403) {
          throw err;
        }
      }
      recordFailure();
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Invalid or missing admin credentials',
      });
    }

    if (isRunnerSessionId(verified.sessionId) || verified.sessionKind !== 'user') {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Runner control tokens are not permitted for administrator endpoints',
      });
    }
    const user = deps.identityService.getUserById(verified.actorUserId);
    if (!user || !isAllowlistedAdminSession(user, verified.authProvenance, config)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Administrator access required',
      });
    }

    const actor: AdminActor = {
      kind: 'admin_user',
      userId: user.id,
      sessionId: verified.sessionId,
      email: user.email,
      username: user.username,
      displayName: user.displayName,
      avatarUrl: user.avatarUrl ?? null,
      label: resolveUserAdminLabel(user),
    };
    c.set('adminActor', actor);
    await next();
  };
}
