import type { MiddlewareHandler } from 'hono';
import { AppError } from '../../shared/errors.js';
import type { AppEnv, AuthContext } from '../../shared/http.js';
import type { AuthService } from './service.js';

export type { AuthContext };

export function extractBearerToken(header: string | undefined): string | null {
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match?.[1]?.trim() || null;
}

export function createRequireAuthMiddleware(
  authService: AuthService,
  opts?: { allowRunner?: boolean; requireRunnerOnly?: boolean },
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const token = extractBearerToken(c.req.header('authorization'));
    if (!token) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Missing Authorization Bearer token',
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
    c.set('auth', {
      actorUserId: verified.actorUserId,
      sessionId: verified.sessionId,
      activeSpaceId,
      sessionKind: verified.sessionKind,
      authProvenance: verified.authProvenance,
      ...(verified.authEpoch !== undefined ? { authEpoch: verified.authEpoch } : {}),
    });
    await next();
  };
}
