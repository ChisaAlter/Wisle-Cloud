import type { MiddlewareHandler } from 'hono';
import { AppError } from '../../shared/errors.js';
import type { AppEnv, AuthContext } from '../../shared/http.js';
import type { IdentityService } from '../identity/service.js';
import { isDataPlaneJwt } from './data-plane-token.js';
import type { AuthService } from './service.js';

export type { AuthContext };

export const FORBIDDEN_QUERY_TOKEN_PARAMS = new Set([
  'token',
  'access_token',
  'jwt',
  'authorization',
  'auth_token',
  'bearer',
  'data_plane_token',
]);

export function hasForbiddenTokenInQuery(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl, 'http://localhost');
    for (const key of parsed.searchParams.keys()) {
      if (FORBIDDEN_QUERY_TOKEN_PARAMS.has(key.toLowerCase())) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

export function assertNoTokenInQuery(rawUrl: string): void {
  if (hasForbiddenTokenInQuery(rawUrl)) {
    throw new AppError({
      code: 'JWT_IN_QUERY_FORBIDDEN',
      status: 401,
      message: 'Authentication tokens in URL query parameters are strictly forbidden',
      details: { wsCloseCode: 4001 },
    });
  }
}

export function extractBearerToken(header: string | undefined): string | null {
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match?.[1]?.trim() || null;
}

export function extractSpaceIdFromRequestUrl(rawUrl: string): string | undefined {
  try {
    const parsed = new URL(rawUrl, 'http://localhost');
    const pathMatch = /^(?:\/api\/v1)?\/spaces\/([^/]+)/.exec(parsed.pathname);
    if (pathMatch?.[1]) {
      const decoded = decodeURIComponent(pathMatch[1]).trim();
      if (decoded) return decoded;
    }
    const querySpaceId = parsed.searchParams.get('spaceId')?.trim();
    if (querySpaceId) return querySpaceId;
  } catch {
    // Ignore malformed URL
  }
  return undefined;
}

export function createRequireAuthMiddleware(
  authService: AuthService,
  opts?: { allowRunner?: boolean; requireRunnerOnly?: boolean; identityService?: IdentityService },
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    assertNoTokenInQuery(c.req.url);
    const token = extractBearerToken(c.req.header('authorization'));
    if (!token) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Missing Authorization Bearer token',
      });
    }
    if (isDataPlaneJwt(token)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Scoped data-plane tokens cannot be used on control-plane APIs',
      });
    }
    const verified = await authService.verifyBearerToken(token, {
      allowRunner: opts?.allowRunner,
      requireRunnerOnly: opts?.requireRunnerOnly,
    });
    const spaceOverride = c.req.header('x-wisle-space-id')?.trim();
    const activeSpaceId =
      verified.sessionKind === 'runner'
        ? verified.activeSpaceId
        : spaceOverride || verified.activeSpaceId;

    const tenantId = opts?.identityService
      ? opts.identityService.resolveTenantIdForUser(verified.actorUserId)
      : undefined;

    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim();
    if (headerTenantId && opts?.identityService) {
      const explicitSpaceId =
        extractSpaceIdFromRequestUrl(c.req.url) ||
        (verified.sessionKind !== 'runner' ? spaceOverride || undefined : undefined);

      if (explicitSpaceId) {
        // Strictly verify BOTH space membership AND space tenant ownership (eliminates spaceId<->tenantId oracle
        // and allows legitimate team-space members passing team space's tenantId).
        opts.identityService.resolveExecutionContext(verified.actorUserId, explicitSpaceId, {
          expectedTenantId: headerTenantId,
        });
      } else if (tenantId && headerTenantId !== tenantId) {
        throw new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: 'X-Wisle-Tenant-Id header does not match authorized tenant',
        });
      }
    }

    c.set('auth', {
      actorUserId: verified.actorUserId,
      sessionId: verified.sessionId,
      activeSpaceId,
      ...(tenantId ? { tenantId } : {}),
      sessionKind: verified.sessionKind,
      authProvenance: verified.authProvenance,
      ...(verified.authEpoch !== undefined ? { authEpoch: verified.authEpoch } : {}),
    });
    await next();
  };
}
