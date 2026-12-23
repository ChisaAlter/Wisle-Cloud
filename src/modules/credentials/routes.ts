import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import {
  CREDENTIAL_ENV_KEY_RE,
  MAX_CREDENTIAL_ENV_KEYS,
  type CredentialsService,
} from './service.js';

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

const EnvKeyNameSchema = z
  .string()
  .regex(CREDENTIAL_ENV_KEY_RE, 'Invalid POSIX environment variable name');

const EnvKeysArraySchema = z
  .array(EnvKeyNameSchema)
  .max(MAX_CREDENTIAL_ENV_KEYS * 2)
  .refine((keys) => new Set(keys).size <= MAX_CREDENTIAL_ENV_KEYS, {
    message: `envKeys cannot exceed ${MAX_CREDENTIAL_ENV_KEYS} unique entries`,
  });

const SecretEnvRecordSchema = z
  .record(EnvKeyNameSchema, z.string())
  .refine((obj) => Object.keys(obj).length <= MAX_CREDENTIAL_ENV_KEYS, {
    message: `secret.env cannot exceed ${MAX_CREDENTIAL_ENV_KEYS} entries`,
  });

const ApiKeySecretSchema = z
  .object({
    apiKey: z.string().min(1).optional(),
    baseUrl: z.string().url().optional(),
    env: SecretEnvRecordSchema.optional(),
    extraEnv: SecretEnvRecordSchema.optional(),
  })
  .refine(
    (secret) =>
      Boolean(
        (secret.apiKey && secret.apiKey.length > 0) ||
          (secret.env && Object.keys(secret.env).length > 0) ||
          (secret.extraEnv && Object.keys(secret.extraEnv).length > 0),
      ),
    { message: 'api_key credential requires secret.apiKey or non-empty secret.env' },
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
    envKeys: EnvKeysArraySchema.optional(),
    secret: ApiKeySecretSchema,
  }),
  z.object({
    id: z.string().min(1).optional(),
    scope: z.enum(['personal', 'space']),
    spaceId: z.string().min(1).nullable().optional(),
    provider: z.string().min(1),
    modelPattern: z.string().min(1).optional(),
    authKind: z.literal('oauth'),
    label: z.string().min(1).max(120),
    envKeys: EnvKeysArraySchema.optional(),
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

const PatchCredentialSchema = z
  .object({
    label: z.string().min(1).max(120).optional(),
    modelPattern: z.string().min(1).optional(),
    envKeys: EnvKeysArraySchema.optional(),
  })
  .refine(
    (body) =>
      body.label !== undefined || body.modelPattern !== undefined || body.envKeys !== undefined,
    { message: 'At least one updatable field (label, modelPattern, envKeys) is required' },
  );

const AccessTokenBrokerSchema = z.object({
  minTtlSec: z.number().int().min(300).max(86400).optional(),
});

const UnsealCredentialSchema = z.object({
  spaceId: z.string().min(1).max(256).nullable().optional(),
  deviceId: z.string().min(1).max(256).nullable().optional(),
});

const ResolveRouteSchema = z.object({
  spaceId: z.string().min(1).optional(),
  provider: z.string().min(1),
  model: z.string().min(1),
  blockServerFallback: z.boolean().optional(),
});

function extractClientIp(c: Context<AppEnv>): string | null {
  const xff = c.req.header('x-forwarded-for');
  if (xff) {
    const first = xff.split(',')[0]?.trim();
    if (first) return first;
  }
  const realIp = c.req.header('x-real-ip')?.trim();
  if (realIp) return realIp;
  return c.env.incoming?.socket?.remoteAddress ?? null;
}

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

  credentialsRouter.patch('/:id', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, PatchCredentialSchema);
    const meta = credentialsService.updateCredentialMeta(auth.actorUserId, c.req.param('id'), body);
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

  credentialsRouter.post('/:id/revoke', (c) => {
    const auth = c.get('auth');
    const meta = credentialsService.revokeCredential(auth.actorUserId, c.req.param('id'));
    return okJson(c, meta);
  });

  credentialsRouter.post('/:id/unseal', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? UnsealCredentialSchema.parse(JSON.parse(rawText)) : {};
    const unsealed = credentialsService.unsealCredential(auth.actorUserId, c.req.param('id'), {
      spaceId: body.spaceId ?? null,
      deviceId: body.deviceId ?? null,
      authEpoch: auth.authEpoch,
      ip: extractClientIp(c),
    });
    return okJson(c, unsealed);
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
