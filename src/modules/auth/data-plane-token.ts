import { randomBytes } from 'node:crypto';
import { and, eq, isNull, lte } from 'drizzle-orm';
import { SignJWT, decodeProtectedHeader, jwtVerify } from 'jose';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { dataPlaneTokenJtis } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { DataPlaneTokenContext } from '../../shared/http.js';
import type { IdentityService } from '../identity/service.js';

export const DATA_PLANE_JWT_TYP = 'wisle-dp+jwt';
export const DEFAULT_DATA_PLANE_AUDIENCE = 'wisle-data-plane';
export const MAX_DATA_PLANE_TTL_SEC = 300;
const JTI_CLOCK_SKEW_SEC = 60;

export const ALLOWED_DATA_PLANE_AUDIENCES = new Set([
  'wisle-data-plane',
  'space-proxy',
  'space-mux',
  'space-bots',
  'staged-read',
]);

export interface MintDataPlaneTokenInput {
  audience?: string;
  endpoint?: string;
  ttlSec?: number;
  singleUse?: boolean;
  operationId?: string;
}

export interface MintedDataPlaneToken {
  token: string;
  tokenType: 'Bearer';
  jti: string;
  tenantId: string;
  spaceId: string;
  audience: string;
  endpoint: string;
  singleUse: boolean;
  operationId: string | null;
  issuedAtMs: number;
  expiresAtMs: number;
  ttlSec: number;
}

export interface VerifiedDataPlaneToken {
  actorUserId: string;
  sessionId: string;
  activeSpaceId: string;
  tenantId: string;
  authEpoch?: number;
  dataPlaneToken: DataPlaneTokenContext;
}

export function isDataPlaneJwt(token: string): boolean {
  try {
    const header = decodeProtectedHeader(token);
    return header.typ === DATA_PLANE_JWT_TYP;
  } catch {
    return false;
  }
}

function normalizeEndpointPrefix(raw?: string): string {
  const trimmed = (raw ?? '/api').trim();
  if (!trimmed || trimmed === '*') return '*';
  if (!trimmed.startsWith('/')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Data-plane token endpoint must be "*" or start with "/"',
    });
  }
  if (trimmed.includes('..') || trimmed.includes('\\') || trimmed.includes('\0')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid data-plane token endpoint path',
    });
  }
  return trimmed.length > 1 ? trimmed.replace(/\/+$/, '') : trimmed;
}

function endpointMatchesPrefix(boundPrefix: string, actualPath: string): boolean {
  if (boundPrefix === '*') return true;
  const normalizedActual =
    actualPath.length > 1 ? actualPath.replace(/\/+$/, '') : actualPath;
  if (normalizedActual === boundPrefix) return true;
  const prefixWithSlash = boundPrefix.endsWith('/') ? boundPrefix : `${boundPrefix}/`;
  return normalizedActual.startsWith(prefixWithSlash);
}

export class DataPlaneTokenService {
  private readonly now: () => number;

  constructor(
    private readonly config: Pick<WisleCloudConfig, 'jwtSecret' | 'jwtIssuer' | 'dataPlaneTokenMaxTtlSec'>,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: { now?: () => number } = {},
  ) {
    this.now = options.now ?? (() => Date.now());
  }

  async mintToken(
    actorUserId: string,
    sessionId: string,
    spaceId: string,
    input: MintDataPlaneTokenInput = {},
    opts: { expectedTenantId?: string; authEpoch?: number } = {},
  ): Promise<MintedDataPlaneToken> {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      expectedTenantId: opts.expectedTenantId,
    });

    const maxTtl = Math.min(MAX_DATA_PLANE_TTL_SEC, this.config.dataPlaneTokenMaxTtlSec ?? MAX_DATA_PLANE_TTL_SEC);
    const ttlSec = input.ttlSec ?? Math.min(120, maxTtl);
    if (!Number.isInteger(ttlSec) || ttlSec < 1 || ttlSec > maxTtl) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Data-plane token ttlSec must be an integer between 1 and ${maxTtl}`,
      });
    }

    const audience = (input.audience ?? DEFAULT_DATA_PLANE_AUDIENCE).trim();
    if (!audience || !ALLOWED_DATA_PLANE_AUDIENCES.has(audience)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Invalid data-plane token audience '${audience}'; allowed: ${Array.from(ALLOWED_DATA_PLANE_AUDIENCES).join(', ')}`,
      });
    }

    const endpoint = normalizeEndpointPrefix(input.endpoint);
    const singleUse = input.singleUse === true;
    const operationId = input.operationId?.trim() || null;

    const nowMs = this.now();
    const iatSec = Math.floor(nowMs / 1000);
    const expSec = iatSec + ttlSec;
    const expiresAtMs = expSec * 1000;
    const jti = `dpt_${randomBytes(16).toString('hex')}`;
    const authEpoch = opts.authEpoch ?? this.identity.getUserAuthEpoch(actorUserId) ?? 1;

    const key = new TextEncoder().encode(this.config.jwtSecret);
    const claims: Record<string, unknown> = {
      sid: sessionId,
      tid: execCtx.tenantId,
      spc: spaceId,
      ep: endpoint,
      su: singleUse,
      ae: authEpoch,
    };
    if (operationId) {
      claims.op = operationId;
    }

    const token = await new SignJWT(claims)
      .setProtectedHeader({ alg: 'HS256', typ: DATA_PLANE_JWT_TYP })
      .setIssuer(this.config.jwtIssuer)
      .setSubject(actorUserId)
      .setAudience(audience)
      .setJti(jti)
      .setIssuedAt(iatSec)
      .setExpirationTime(expSec)
      .sign(key);

    this.db
      .insert(dataPlaneTokenJtis)
      .values({
        jti,
        tenantId: execCtx.tenantId,
        spaceId,
        actorUserId,
        audience,
        endpoint,
        singleUse,
        operationId,
        issuedAtMs: nowMs,
        expiresAtMs: (expSec + JTI_CLOCK_SKEW_SEC) * 1000,
        consumedAtMs: null,
        revokedAtMs: null,
      })
      .run();

    return {
      token,
      tokenType: 'Bearer',
      jti,
      tenantId: execCtx.tenantId,
      spaceId,
      audience,
      endpoint,
      singleUse,
      operationId,
      issuedAtMs: nowMs,
      expiresAtMs,
      ttlSec,
    };
  }

  async verifyToken(
    token: string,
    expected: {
      spaceId: string;
      allowedAudiences: readonly string[];
      endpoint: string;
      expectedTenantId?: string;
    },
  ): Promise<VerifiedDataPlaneToken> {
    let header: ReturnType<typeof decodeProtectedHeader>;
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_INVALID',
        status: 401,
        message: 'Malformed data-plane capability token',
      });
    }
    if (header.typ !== DATA_PLANE_JWT_TYP) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_INVALID',
        status: 401,
        message: 'Invalid data-plane token type',
      });
    }

    const key = new TextEncoder().encode(this.config.jwtSecret);
    const nowMs = this.now();
    const nowSec = Math.floor(nowMs / 1000);
    let payload: Record<string, unknown>;
    try {
      const verified = await jwtVerify(token, key, {
        issuer: this.config.jwtIssuer,
        algorithms: ['HS256'],
        currentDate: new Date(nowMs),
      });
      payload = verified.payload as Record<string, unknown>;
    } catch (err) {
      const joseCode = (err as { code?: unknown })?.code;
      if (joseCode === 'ERR_JWT_EXPIRED') {
        throw new AppError({
          code: 'DATA_PLANE_TOKEN_EXPIRED',
          status: 401,
          message: 'Data-plane capability token has expired',
        });
      }
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_INVALID',
        status: 401,
        message: 'Invalid data-plane capability token signature',
      });
    }

    const sub = typeof payload.sub === 'string' ? payload.sub : '';
    const sid = typeof payload.sid === 'string' ? payload.sid : '';
    const tid = typeof payload.tid === 'string' ? payload.tid : '';
    const spc = typeof payload.spc === 'string' ? payload.spc : '';
    const ep = typeof payload.ep === 'string' ? payload.ep : '';
    const jti = typeof payload.jti === 'string' ? payload.jti : '';
    const aud = typeof payload.aud === 'string' ? payload.aud : '';
    const exp = typeof payload.exp === 'number' ? payload.exp : 0;
    const iat = typeof payload.iat === 'number' ? payload.iat : 0;
    const su = payload.su === true;
    const op = typeof payload.op === 'string' ? payload.op : undefined;
    const ae = typeof payload.ae === 'number' && Number.isInteger(payload.ae) ? payload.ae : undefined;

    if (!sub || !sid || !tid || !spc || !ep || !jti || !aud || !exp || exp - iat > MAX_DATA_PLANE_TTL_SEC) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_INVALID',
        status: 401,
        message: 'Data-plane capability token is missing required claims or exceeds max TTL',
      });
    }
    if (exp <= nowSec) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_EXPIRED',
        status: 401,
        message: 'Data-plane capability token has expired',
      });
    }

    // Strict audience binding check
    if (!expected.allowedAudiences.includes(aud)) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_AUDIENCE_MISMATCH',
        status: 403,
        message: `Data-plane token audience '${aud}' is not permitted for this endpoint`,
        details: { audience: aud, allowedAudiences: expected.allowedAudiences },
      });
    }

    // Strict space binding check
    if (spc !== expected.spaceId) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_SPACE_MISMATCH',
        status: 403,
        message: `Data-plane token is bound to space '${spc}', not '${expected.spaceId}'`,
      });
    }

    // Strict tenant binding check
    const actualSpaceTenantId =
      expected.expectedTenantId ?? this.identity.resolveTenantIdForSpace(expected.spaceId);
    if (!actualSpaceTenantId || tid !== actualSpaceTenantId) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_TENANT_MISMATCH',
        status: 403,
        message: 'Data-plane token tenant does not match target space tenant',
      });
    }

    // Strict endpoint prefix binding check
    if (!endpointMatchesPrefix(ep, expected.endpoint)) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_ENDPOINT_MISMATCH',
        status: 403,
        message: `Data-plane token endpoint '${ep}' does not authorize '${expected.endpoint}'`,
      });
    }

    // Verify authEpoch freshness so password reset / session revocation invalidates data-plane tokens.
    // authEpoch (ae) is mandatory on all data-plane capability tokens.
    const dbEpoch = this.identity.getUserAuthEpoch(sub);
    if (dbEpoch === null || ae === undefined || ae < dbEpoch) {
      throw new AppError({
        code: 'AUTH_EPOCH_STALE',
        status: 401,
        message: 'Data-plane token authEpoch is missing or stale',
      });
    }

    // Verify jti registry & atomic single-use replay protection
    const jtiRow = this.db
      .select()
      .from(dataPlaneTokenJtis)
      .where(eq(dataPlaneTokenJtis.jti, jti))
      .get();
    if (!jtiRow || jtiRow.revokedAtMs !== null) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_REPLAYED',
        status: 403,
        message: 'Data-plane token has been revoked or is unrecognized',
      });
    }
    if (
      jtiRow.spaceId !== spc ||
      jtiRow.tenantId !== tid ||
      jtiRow.audience !== aud
    ) {
      throw new AppError({
        code: 'DATA_PLANE_TOKEN_INVALID',
        status: 403,
        message: 'Data-plane token claims do not match issued jti record',
      });
    }

    if (su || jtiRow.singleUse) {
      const updated = this.db
        .update(dataPlaneTokenJtis)
        .set({ consumedAtMs: nowMs })
        .where(
          and(
            eq(dataPlaneTokenJtis.jti, jti),
            isNull(dataPlaneTokenJtis.consumedAtMs),
            isNull(dataPlaneTokenJtis.revokedAtMs),
          ),
        )
        .run();
      if (updated.changes !== 1) {
        throw new AppError({
          code: 'DATA_PLANE_TOKEN_REPLAYED',
          status: 403,
          message: 'Single-use data-plane token jti has already been replayed',
        });
      }
    }

    return {
      actorUserId: sub,
      sessionId: sid,
      activeSpaceId: spc,
      tenantId: tid,
      ...(ae !== undefined ? { authEpoch: ae } : {}),
      dataPlaneToken: {
        jti,
        tenantId: tid,
        spaceId: spc,
        audience: aud,
        endpoint: ep,
        singleUse: su || jtiRow.singleUse,
        ...(op ? { operationId: op } : {}),
        exp,
      },
    };
  }

  revokeJti(
    actorUserId: string,
    spaceId: string,
    jti: string,
    opts: { expectedTenantId?: string } = {},
  ): { jti: string; revoked: boolean } {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      expectedTenantId: opts.expectedTenantId,
    });
    const jtiRow = this.db
      .select()
      .from(dataPlaneTokenJtis)
      .where(
        and(
          eq(dataPlaneTokenJtis.jti, jti),
          eq(dataPlaneTokenJtis.spaceId, spaceId),
          eq(dataPlaneTokenJtis.tenantId, execCtx.tenantId),
        ),
      )
      .get();
    if (!jtiRow) {
      return { jti, revoked: false };
    }
    const isAdminOrOwner = execCtx.role === 'owner' || execCtx.role === 'admin';
    if (jtiRow.actorUserId !== actorUserId && !isAdminOrOwner) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Only the token owner or a space owner/admin may revoke this data-plane token',
      });
    }
    const nowMs = this.now();
    const res = this.db
      .update(dataPlaneTokenJtis)
      .set({ revokedAtMs: nowMs })
      .where(
        and(
          eq(dataPlaneTokenJtis.jti, jti),
          eq(dataPlaneTokenJtis.spaceId, spaceId),
          eq(dataPlaneTokenJtis.tenantId, execCtx.tenantId),
          isNull(dataPlaneTokenJtis.revokedAtMs),
        ),
      )
      .run();
    return { jti, revoked: res.changes > 0 };
  }

  pruneExpiredJtis(nowMs: number = this.now()): number {
    return this.db
      .delete(dataPlaneTokenJtis)
      .where(lte(dataPlaneTokenJtis.expiresAtMs, nowMs))
      .run().changes;
  }
}
