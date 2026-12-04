import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import { parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { CredentialsService } from './service.js';

const RunnerCloudCredentialRequestSchema = z.object({
  action: z.string().min(1),
  ref: z.string().optional(),
  key: z.string().optional(),
  spaceId: z.string().min(1).optional(),
});

/**
 * Runner-facing Mode A cloud credential endpoint matching `cloud-credential-decorator.js`:
 * mounted at `/api/v1/runner` -> `POST /api/v1/runner/desktop/cloud-credentials`.
 */
export function createRunnerCredentialRoutes(
  credentialsService: CredentialsService,
  requireAuth: MiddlewareHandler<AppEnv>,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', requireAuth);

  router.post('/desktop/cloud-credentials', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RunnerCloudCredentialRequestSchema);
    if (auth.sessionKind === 'runner' && body.spaceId && body.spaceId !== auth.activeSpaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Runner control token is scoped to its bound space',
      });
    }
    const targetSpaceId = body.spaceId ?? auth.activeSpaceId;
    const outcome = await credentialsService.handleRunnerCredentialRequest(
      auth.actorUserId,
      targetSpaceId,
      {
        action: body.action,
        ref: body.ref,
        key: body.key,
      },
    );
    return c.json(outcome);
  });

  return router;
}
