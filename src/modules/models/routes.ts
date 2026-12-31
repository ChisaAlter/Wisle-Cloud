import type Database from 'better-sqlite3';
import { isIP } from 'node:net';
import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import { isPrivateOrReservedIp, isReservedHostname } from '../../shared/outbound-http.js';
import { okJson, readBodyWithLimit, type AppEnv } from '../../shared/http.js';
import { decryptCredentialPayload, encryptCredentialEnvelope } from '../credentials/crypto.js';
import type { IdentityService } from '../identity/service.js';
import type { ModelRelay } from './relay.js';

const text = z.string().trim().min(1).max(512);
const provider = z.object({
  id: text.optional(),
  label: text,
  baseUrl: z.string().max(2048).url().refine(value => {
    const url = new URL(value);
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (isIP(host) ? isPrivateOrReservedIp(host) : isReservedHostname(host)) return false;
    return url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash;
  }),
  apiFormat: text,
  models: z.array(z.object({
    id: text,
    label: text,
    contextWindow: z.number().int().positive().optional(),
  })).min(1).max(1024),
  enabled: z.boolean(),
  apiKey: z.string().trim().min(1).max(32768).optional(),
});

function invalid(): never {
  throw new AppError({ status: 400, code: 'VALIDATION_ERROR', message: 'Invalid model configuration' });
}

async function body<T>(req: Request, schema: z.ZodType<T>) {
  const bytes = await readBodyWithLimit(req, 1024 * 1024);
  try {
    return schema.parse(JSON.parse(bytes.toString('utf8')));
  } catch {
    invalid();
  }
}

interface Row {
  id: string;
  version: number;
  metadata: string | null;
  credential: string | null;
}

const scope = 'user_id = ? AND space_id = ?';

export function sharingEnabled(db: Database.Database, userId: string, spaceId: string) {
  const row = db.prepare(`SELECT ms.enabled AS enabled
    FROM space_members sm
    LEFT JOIN model_sharing ms ON ms.user_id = sm.user_id AND ms.space_id = sm.space_id
    WHERE sm.user_id = ? AND sm.space_id = ?`).get(userId, spaceId) as { enabled: number | null } | undefined;
  if (!row) return false;
  if (row.enabled === null || row.enabled === undefined) return true;
  return Boolean(row.enabled);
}

export function createModelRoutes(
  db: Database.Database, masterKey: Buffer, identity: IdentityService,
  requireAuth: MiddlewareHandler<AppEnv>, relay: ModelRelay,
) {
  const router = new Hono<AppEnv>();
  const path = '/:spaceId/models';
  const read = db.prepare(`SELECT * FROM space_models WHERE ${scope} AND id = ?`);
  const write = db.prepare(`INSERT INTO space_models(user_id, space_id, id, version, metadata, credential)
    VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, space_id, id) DO UPDATE SET
    version = excluded.version, metadata = excluded.metadata, credential = excluded.credential`);
  const latest = db.prepare(`SELECT COALESCE(MAX(version), 0) FROM space_models WHERE ${scope}`).pluck();
  const authorize: MiddlewareHandler<AppEnv> = async (c, next) => {
    const { actorUserId, activeSpaceId, sessionKind } = c.get('auth');
    if (sessionKind !== 'user' || activeSpaceId !== c.req.param('spaceId')) {
      throw new AppError({ status: 403, code: 'AUTH_FORBIDDEN', message: 'User space session required' });
    }
    identity.resolveExecutionContext(actorUserId, activeSpaceId);
    c.header('Cache-Control', 'no-store');
    await next();
  };
  router.use(`${path}/*`, requireAuth, authorize);
  router.get(`${path}/settings`, c => {
    const { actorUserId, activeSpaceId } = c.get('auth');
    return okJson(c, { enabled: sharingEnabled(db, actorUserId, activeSpaceId) });
  });
  router.put(`${path}/settings`, async c => {
    const { actorUserId, activeSpaceId } = c.get('auth');
    const { enabled } = await body(c.req.raw, z.object({ enabled: z.boolean() }));
    db.prepare(`INSERT INTO model_sharing VALUES (?, ?, ?)
      ON CONFLICT(user_id, space_id) DO UPDATE SET enabled = excluded.enabled`)
      .run(actorUserId, activeSpaceId, Number(enabled));
    if (!enabled) relay.disable(actorUserId, activeSpaceId);
    return okJson(c, { enabled });
  });
  function check(userId: string, spaceId: string) {
    if (!sharingEnabled(db, userId, spaceId)) {
      throw new AppError({ status: 403, code: 'AUTH_FORBIDDEN', message: 'Model sharing disabled' });
    }
  }
  router.get(path, c => {
    const { actorUserId: user, activeSpaceId: space } = c.get('auth');
    const since = Number(c.req.query('sinceVersion') ?? 0);
    if (!Number.isSafeInteger(since) || since < 0) invalid();
    const data = db.transaction(() => {
      check(user, space);
      const version = latest.get(user, space) as number;
      const rows = db.prepare(`SELECT id, version, metadata FROM space_models
        WHERE ${scope} AND version > ? ORDER BY version`).all(user, space, since) as Row[];
      const models = [];
      const deleted = [];
      for (const row of rows) {
        if (row.metadata) models.push(JSON.parse(row.metadata));
        else deleted.push({ id: row.id, version: row.version });
      }
      return { version, models, deleted, relays: relay.list(user, space) };
    })();
    return okJson(c, data);
  });
  router.put(`${path}/:id`, async c => {
    const { actorUserId: user, activeSpaceId: space } = c.get('auth');
    const id = c.req.param('id');
    const { apiKey, id: supplied, ...fields } = await body(c.req.raw, provider);
    if (id !== text.parse(id) || id === 'settings' || (supplied && supplied !== id)) invalid();
    const result = db.transaction(() => {
      check(user, space);
      const old = read.get(user, space, id) as Row | undefined;
      let credential = old?.credential;
      if (apiKey) {
        credential = JSON.stringify(encryptCredentialEnvelope(masterKey, { apiKey }, {
          credentialId: id, ownerUserId: user, spaceId: space, scope: 'space-model',
        }));
      } else if (!credential || !old?.metadata || JSON.parse(old.metadata).baseUrl !== fields.baseUrl) {
        invalid();
      }
      const version = Number(latest.get(user, space)) + 1;
      const model = { id, ...fields, version, updatedAt: new Date().toISOString(), hasCredential: true };
      write.run(user, space, id, version, JSON.stringify(model), credential);
      return model;
    }).immediate();
    return okJson(c, result);
  });
  router.delete(`${path}/:id`, c => {
    const { actorUserId: user, activeSpaceId: space } = c.get('auth');
    const id = c.req.param('id');
    const result = db.transaction(() => {
      const row = read.get(user, space, id) as Row | undefined;
      if (!row) throw new AppError({ status: 404, code: 'NOT_FOUND', message: 'Model not found' });
      if (!row.metadata) return { id, version: row.version };
      const version = Number(latest.get(user, space)) + 1;
      write.run(user, space, id, version, null, null);
      return { id, version };
    }).immediate();
    return okJson(c, result);
  });
  router.get(`${path}/:id/credential`, c => {
    const { actorUserId: user, activeSpaceId: space } = c.get('auth');
    const id = c.req.param('id');
    check(user, space);
    const row = read.get(user, space, id) as Row | undefined;
    if (!row?.credential) throw new AppError({ status: 404, code: 'NOT_FOUND', message: 'Model not found' });
    const { apiKey } = decryptCredentialPayload<{ apiKey: string }>(masterKey, JSON.parse(row.credential), {
      credentialId: id, ownerUserId: user, spaceId: space, scope: 'space-model',
    });
    return okJson(c, { id, version: row.version, apiKey });
  });
  return router;
}
