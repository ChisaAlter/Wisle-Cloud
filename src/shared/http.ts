import { randomUUID } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { Context } from 'hono';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import { ZodError } from 'zod';
import type { AdminActor } from '../modules/admin/types.js';
import { AppError } from './errors.js';

export type AuthMethod = 'password' | 'external_oauth' | 'runner';

export interface AuthProvenance {
  method: AuthMethod;
  providerId: string | null;
  externalSubject: string | null;
  verifiedEmail: string | null;
}

export interface DataPlaneTokenContext {
  jti: string;
  tenantId: string;
  spaceId: string;
  audience: string;
  endpoint: string;
  singleUse: boolean;
  operationId?: string;
  exp: number;
}

export interface AuthContext {
  actorUserId: string;
  sessionId: string;
  activeSpaceId: string;
  tenantId?: string;
  sessionKind: 'user' | 'runner';
  authProvenance: AuthProvenance;
  authEpoch?: number;
  dataPlaneToken?: DataPlaneTokenContext;
}

export type AppEnv = {
  Bindings: {
    incoming?: IncomingMessage;
  };
  Variables: {
    requestId: string;
    auth: AuthContext;
    adminActor?: AdminActor;
  };
};

export function getRequestId(c: Context<AppEnv>): string {
  const existing = c.get('requestId');
  if (existing) return existing;
  const generated = `req_${randomUUID().replace(/-/g, '')}`;
  c.set('requestId', generated);
  return generated;
}

export function okJson<T>(c: Context<AppEnv>, data: T, status: ContentfulStatusCode = 200) {
  return c.json(
    {
      ok: true as const,
      data,
      requestId: getRequestId(c),
    },
    status,
  );
}

export function applyRetryAfterHeader(c: Context<AppEnv>, err: unknown): void {
  if (!(err instanceof AppError) || err.status !== 429) {
    return;
  }
  const retryAfterSec =
    err.details && typeof err.details === 'object'
      ? (err.details as { retryAfterSec?: unknown }).retryAfterSec
      : undefined;
  if (
    typeof retryAfterSec === 'number' &&
    Number.isInteger(retryAfterSec) &&
    retryAfterSec > 0
  ) {
    c.header('Retry-After', String(retryAfterSec));
  }
}

export function errorJson(c: Context<AppEnv>, err: unknown) {
  const requestId = getRequestId(c);

  if (err instanceof AppError) {
    applyRetryAfterHeader(c, err);
    return c.json(
      {
        ok: false as const,
        error: {
          code: err.code,
          message: err.message,
          retryable: err.retryable,
          ...(err.details ? { details: err.details } : {}),
          requestId,
        },
      },
      err.status as ContentfulStatusCode,
    );
  }

  if (err instanceof ZodError) {
    return c.json(
      {
        ok: false as const,
        error: {
          code: 'VALIDATION_ERROR' as const,
          message: 'Request validation failed',
          retryable: false,
          details: { issues: err.issues },
          requestId,
        },
      },
      400,
    );
  }

  if (err instanceof SyntaxError && err.message.toLowerCase().includes('json')) {
    return c.json(
      {
        ok: false as const,
        error: {
          code: 'VALIDATION_ERROR' as const,
          message: 'Malformed JSON body',
          retryable: false,
          requestId,
        },
      },
      400,
    );
  }

  return c.json(
    {
      ok: false as const,
      error: {
        code: 'INTERNAL_ERROR' as const,
        message: 'Internal server error',
        retryable: true,
        requestId,
      },
    },
    500,
  );
}

export async function parseJsonBody<T>(c: Context<AppEnv>, parser: { parse: (input: unknown) => T }): Promise<T> {
  const raw = await c.req.json();
  return parser.parse(raw);
}

/**
 * Stream-read a Request body while strictly enforcing a maximum byte cap before full buffering.
 */
export async function readBodyWithLimit(
  req: Request,
  maxBytes: number,
  label = 'Request body',
): Promise<Buffer> {
  const contentLengthHeader = req.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid Content-Length header',
      });
    }
    const declared = Number(trimmed);
    if (declared > maxBytes) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 413,
        message: `${label} exceeds limit of ${maxBytes} bytes`,
      });
    }
  }

  if (!req.body) {
    return Buffer.alloc(0);
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel('BODY_LIMIT_EXCEEDED').catch(() => {});
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 413,
          message: `${label} exceeds limit of ${maxBytes} bytes`,
        });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks, totalBytes);
}
