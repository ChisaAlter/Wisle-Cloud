import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { CredentialsService } from './service.js';

const OAuthEndpointUrlSchema = z
  .string()
  .url()
  .refine(
    (raw) => {
      try {
        const parsed = new URL(raw);
        return (
          (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
          parsed.username === '' &&
          parsed.password === ''
        );
      } catch {
        return false;
      }
    },
    { message: 'OAuth endpoint URL must use http(s) without embedded credentials' },
  );

const UpsertCredentialSchema = z.discriminatedUnion('authKind', [
  z.object({
    id: z.string().min(1).optional(),
    scope: z.enum(['personal', 'space']),
    spaceId: z.string().min(1).nullable().optional(),
    provider: z.string().min(1),
    modelPattern: z.string().min(1).optional(),
    authKind: z.literal('api_key'),
    label: z.string().min(1).max(120),
    secret: z.object({
      apiKey: z.string().min(1),
      baseUrl: z.string().url().optional(),
    }),
  }),
  z.object({
    id: z.string().min(1).optional(),
    scope: z.enum(['personal', 'space']),
    spaceId: z.string().min(1).nullable().optional(),
    provider: z.string().min(1),
    modelPattern: z.string().min(1).optional(),
    authKind: z.literal('oauth'),
    label: z.string().min(1).max(120),
    secret: z.object({
      accessToken: z.string().min(1),
      refreshToken: z.string().min(1),
      expiresAtMs: z.number().int().positive(),
      tokenUrl: OAuthEndpointUrlSchema.optional(),
      clientId: z.string().min(1).optional(),
      clientSecret: z.string().min(1).optional(),
      serverUrl: OAuthEndpointUrlSchema.optional(),
      scopes: z.array(z.string()).optional(),
    }),
  }),
]);

const AccessTokenBrokerSchema = z.object({
  minTtlSec: z.number().int().min(300).max(86400).optional(),
});

const ResolveRouteSchema = z.object({
  spaceId: z.string().min(1).optional(),
  provider: z.string().min(1),
  model: z.string().min(1),
  blockServerFallback: z.boolean().optional(),
});

export function createCredentialRoutes(
  credentialsService: CredentialsService,
  requireAuth: MiddlewareHandler<AppEnv>,
): { credentialsRouter: Hono<AppEnv>; modelRoutesRouter: Hono<AppEnv> } {
  const credentialsRouter = new Hono<AppEnv>();
  credentialsRouter.use('*', requireAuth);

  credentialsRouter.post('/', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, UpsertCredentialSchema);
    const meta = credentialsService.upsertCredential(auth.actorUserId, body);
    return okJson(c, meta, 201);
  });

  credentialsRouter.get('/', (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.query('spaceId') || auth.activeSpaceId;
    const items = credentialsService.listCredentials(auth.actorUserId, spaceId);
    return okJson(c, { items });
  });

  credentialsRouter.get('/:id', (c) => {
    const auth = c.get('auth');
    const meta = credentialsService.getCredentialMeta(auth.actorUserId, c.req.param('id'));
    return okJson(c, meta);
  });

  credentialsRouter.delete('/:id', async (c) => {
    const auth = c.get('auth');
    const revokeUpstream = c.req.query('revokeUpstream') === 'true';
    const res = await credentialsService.deleteCredential(auth.actorUserId, c.req.param('id'), {
      revokeUpstream,
    });
    return okJson(c, res);
  });

  credentialsRouter.post('/:id/access-token', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? AccessTokenBrokerSchema.parse(JSON.parse(rawText)) : {};
    const token = await credentialsService.mintAccessToken(auth.actorUserId, c.req.param('id'), {
      minTtlSec: body.minTtlSec,
    });
    return okJson(c, token);
  });

  const modelRoutesRouter = new Hono<AppEnv>();
  modelRoutesRouter.use('*', requireAuth);

  modelRoutesRouter.post('/resolve', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, ResolveRouteSchema);
    const resolved = credentialsService.resolveModelRoute({
      actorUserId: auth.actorUserId,
      spaceId: body.spaceId ?? auth.activeSpaceId,
      provider: body.provider,
      model: body.model,
      blockServerFallback: body.blockServerFallback,
    });
    return okJson(c, resolved);
  });

  return { credentialsRouter, modelRoutesRouter };
}
