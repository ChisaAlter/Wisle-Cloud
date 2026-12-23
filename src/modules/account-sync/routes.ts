import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { AppError } from '../../shared/errors.js';
import {
  errorJson,
  getRequestId,
  okJson,
  readBodyWithLimit,
  type AppEnv,
} from '../../shared/http.js';
import type { SpaceDriveService } from './drive-service.js';
import type { AccountProfileSyncService } from './profile-service.js';
import type { AccountE2eeVaultService } from './vault-service.js';

export interface AccountSyncRoutesDeps {
  profileService: AccountProfileSyncService;
  driveService: SpaceDriveService;
  vaultService: AccountE2eeVaultService;
  requireAuth: MiddlewareHandler<AppEnv>;
}

const DRIVE_ARTIFACT_MARKER = '/drive/artifacts/';

async function readBodyEnforcingFileTooLarge(
  req: Request,
  maxBytes: number,
  label: string,
): Promise<Buffer> {
  try {
    return await readBodyWithLimit(req, maxBytes, label);
  } catch (err) {
    if (err instanceof AppError && err.status === 413) {
      throw new AppError({
        code: 'FILE_TOO_LARGE',
        status: 413,
        message: err.message,
      });
    }
    throw err;
  }
}

async function readJsonBodyWithLimit(
  req: Request,
  maxBytes: number,
  label: string,
): Promise<unknown> {
  const buf = await readBodyEnforcingFileTooLarge(req, maxBytes, label);
  const text = buf.toString('utf8');
  if (!text.trim()) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be a valid JSON object`,
    });
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Malformed JSON body',
    });
  }
}

function extractRawDriveArtifactPath(c: Context<AppEnv>): string {
  // Check raw incoming HTTP URL first when available to catch un-normalized `..` segments
  const rawIncomingUrl = c.env?.incoming?.url;
  if (typeof rawIncomingUrl === 'string' && rawIncomingUrl.length > 0) {
    const queryIdx = rawIncomingUrl.indexOf('?');
    const rawPathname = queryIdx >= 0 ? rawIncomingUrl.slice(0, queryIdx) : rawIncomingUrl;
    const rawMarkerIdx = rawPathname.indexOf(DRIVE_ARTIFACT_MARKER);
    if (rawMarkerIdx >= 0) {
      return rawPathname.slice(rawMarkerIdx + DRIVE_ARTIFACT_MARKER.length);
    }
  }
  const pathname = new URL(c.req.url).pathname;
  const markerIdx = pathname.indexOf(DRIVE_ARTIFACT_MARKER);
  if (markerIdx < 0) {
    return '';
  }
  return pathname.slice(markerIdx + DRIVE_ARTIFACT_MARKER.length);
}

function handleAccountSyncError(c: Context<AppEnv>, err: unknown): Response {
  if (
    err instanceof AppError &&
    err.status === 412 &&
    (err.code === 'ETAG_CONFLICT' || err.code === 'DRIVE_ETAG_CONFLICT')
  ) {
    const currentEtag =
      typeof err.details?.currentEtag === 'string' && err.details.currentEtag.length > 0
        ? err.details.currentEtag
        : null;
    if (currentEtag) {
      c.header('ETag', currentEtag);
    }
    const requestId = getRequestId(c);
    return c.json(
      {
        ok: false as const,
        currentEtag,
        error: {
          code: err.code,
          message: err.message,
          retryable: false,
          details: { currentEtag },
          requestId,
        },
      },
      412,
    );
  }
  if (
    err instanceof AppError &&
    err.status === 416 &&
    err.code === 'DRIVE_RANGE_NOT_SATISFIABLE'
  ) {
    const totalBytes = typeof err.details?.totalBytes === 'number' ? err.details.totalBytes : null;
    if (totalBytes !== null) {
      c.header('Content-Range', `bytes */${totalBytes}`);
    }
    return errorJson(c, err);
  }
  throw err;
}

/**
 * Create Plane B Account Sync routes mounted relative to `/api/v1/spaces`:
 * - `GET  /:spaceId/account-profile/:domain`
 * - `PUT  /:spaceId/account-profile/:domain`
 * - `GET  /:spaceId/drive/manifest`
 * - `PUT  /:spaceId/drive/artifacts/*`
 * - `GET  /:spaceId/drive/artifacts/*`
 * - `GET  /:spaceId/e2ee-vault`
 * - `PUT  /:spaceId/e2ee-vault`
 */
export function createAccountSyncRoutes(deps: AccountSyncRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.use('/:spaceId/account-profile/*', deps.requireAuth);
  router.use('/:spaceId/drive/*', deps.requireAuth);
  router.use('/:spaceId/e2ee-vault', deps.requireAuth);

  // --- Plane B: Account Profile Domains (§3.10.1) ---

  router.get('/:spaceId/account-profile/:domain', (c) => {
    const auth = c.get('auth');
    const result = deps.profileService.getDomain(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('domain'),
    );
    c.header('ETag', result.etag);
    return okJson(c, result, 200);
  });

  router.put('/:spaceId/account-profile/:domain', async (c) => {
    const auth = c.get('auth');
    try {
      const body = await readJsonBodyWithLimit(
        c.req.raw,
        deps.profileService.maxPayloadBytes,
        'Account profile payload',
      );
      const result = deps.profileService.putDomain(
        auth.actorUserId,
        c.req.param('spaceId'),
        c.req.param('domain'),
        body,
        { ifMatch: c.req.header('if-match') ?? null },
      );
      c.header('ETag', result.etag);
      return okJson(c, result, 200);
    } catch (err) {
      return handleAccountSyncError(c, err);
    }
  });

  // --- Plane B: Space Drive (§3.10.2) ---

  router.get('/:spaceId/drive/manifest', (c) => {
    const auth = c.get('auth');
    const prefix = c.req.query('prefix');
    const manifest = deps.driveService.getManifest(
      auth.actorUserId,
      c.req.param('spaceId'),
      prefix,
    );
    c.header('ETag', manifest.etag);
    return okJson(c, manifest, 200);
  });

  router.put('/:spaceId/drive/artifacts/*', async (c) => {
    const auth = c.get('auth');
    try {
      const rawArtifactPath = extractRawDriveArtifactPath(c);
      const body = await readBodyEnforcingFileTooLarge(
        c.req.raw,
        deps.driveService.maxArtifactBytes,
        'Space Drive artifact',
      );
      const result = deps.driveService.putArtifact(
        auth.actorUserId,
        c.req.param('spaceId'),
        rawArtifactPath,
        {
          body,
          contentType: c.req.header('content-type') ?? null,
          contentSha256: c.req.header('x-content-sha256') ?? null,
          chunkSha256: c.req.header('x-chunk-sha256') ?? null,
          contentRange: c.req.header('content-range') ?? null,
          ifMatch: c.req.header('if-match') ?? null,
        },
      );
      if (!result.completed) {
        return okJson(
          c,
          {
            partial: true,
            spaceId: result.spaceId,
            path: result.path,
            receivedBytes: result.receivedBytes,
            totalBytes: result.totalBytes,
          },
          200,
        );
      }
      c.header('ETag', result.etag);
      c.header('X-Content-SHA256', result.sha256);
      return okJson(
        c,
        {
          spaceId: result.spaceId,
          path: result.path,
          artifactPath: result.artifactPath,
          sha256: result.sha256,
          size: result.size,
          byteSize: result.byteSize,
          version: result.version,
          etag: result.etag,
          contentType: result.contentType,
          updatedAtMs: result.updatedAtMs,
        },
        result.created ? 201 : 200,
      );
    } catch (err) {
      return handleAccountSyncError(c, err);
    }
  });

  router.get('/:spaceId/drive/artifacts/*', (c) => {
    const auth = c.get('auth');
    try {
      const rawArtifactPath = extractRawDriveArtifactPath(c);
      const result = deps.driveService.getArtifact(
        auth.actorUserId,
        c.req.param('spaceId'),
        rawArtifactPath,
        {
          ifMatch: c.req.header('if-match') ?? null,
          range: c.req.header('range') ?? null,
        },
      );
      const headers = new Headers({
        ETag: result.etag,
        'X-Content-SHA256': result.sha256,
        'Content-Type': result.contentType,
        'Content-Length': String(result.body.byteLength),
        'Accept-Ranges': 'bytes',
      });
      if (result.contentRange) {
        headers.set('Content-Range', result.contentRange);
      }
      return new Response(new Uint8Array(result.body), {
        status: result.status,
        headers,
      });
    } catch (err) {
      return handleAccountSyncError(c, err);
    }
  });

  // --- Plane B: Mode B Zero-Knowledge E2EE Vault (§3.10.3) ---

  router.get('/:spaceId/e2ee-vault', (c) => {
    const auth = c.get('auth');
    const result = deps.vaultService.getVault(auth.actorUserId, c.req.param('spaceId'));
    c.header('ETag', result.etag);
    return okJson(c, result, 200);
  });

  router.put('/:spaceId/e2ee-vault', async (c) => {
    const auth = c.get('auth');
    try {
      const body = await readJsonBodyWithLimit(
        c.req.raw,
        deps.vaultService.maxVaultBytes,
        'Account E2EE vault payload',
      );
      const result = deps.vaultService.putVault(
        auth.actorUserId,
        c.req.param('spaceId'),
        body,
        { ifMatch: c.req.header('if-match') ?? null },
      );
      c.header('ETag', result.etag);
      return okJson(c, result, 200);
    } catch (err) {
      return handleAccountSyncError(c, err);
    }
  });

  return router;
}
