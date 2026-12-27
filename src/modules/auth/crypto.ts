import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { AppError } from '../../shared/errors.js';

const SCRYPT_KEY_LEN = 64;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 } as const;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export const PASSWORD_HASH_MAX_CONCURRENT = 2;
export const PASSWORD_HASH_MAX_QUEUE = 64;

let activePasswordHashes = 0;
let passwordHashInvocationCount = 0;
const passwordHashWaiters: Array<() => void> = [];

export function getPasswordHashInvocationCount(): number {
  return passwordHashInvocationCount;
}

function acquirePasswordHashSlot(): Promise<void> {
  if (activePasswordHashes < PASSWORD_HASH_MAX_CONCURRENT) {
    activePasswordHashes += 1;
    return Promise.resolve();
  }
  if (passwordHashWaiters.length >= PASSWORD_HASH_MAX_QUEUE) {
    return Promise.reject(
      new AppError({
        code: 'RATE_LIMITED',
        status: 429,
        retryable: true,
        message: 'Too many attempts. Please retry in 1 seconds.',
        details: {
          retryAfterSec: 1,
          scope: 'password_hash',
        },
      }),
    );
  }
  return new Promise<void>((resolve) => {
    passwordHashWaiters.push(resolve);
  });
}

function releasePasswordHashSlot(): void {
  const next = passwordHashWaiters.shift();
  if (next) {
    next();
  } else {
    activePasswordHashes = Math.max(0, activePasswordHashes - 1);
  }
}

export async function runWithPasswordHashSlot<T>(fn: () => Promise<T>): Promise<T> {
  await acquirePasswordHashSlot();
  try {
    return await fn();
  } finally {
    releasePasswordHashSlot();
  }
}

function scryptAsync(password: string, salt: Buffer): Promise<Buffer> {
  return runWithPasswordHashSlot(() => {
    passwordHashInvocationCount += 1;
    return new Promise((resolve, reject) => {
      scrypt(password, salt, SCRYPT_KEY_LEN, SCRYPT_PARAMS, (err, derivedKey) => {
        if (err) reject(err);
        else resolve(derivedKey);
      });
    });
  });
}

/**
 * Hash a user password using per-user 16-byte random salt + scrypt.
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = await scryptAsync(password, salt);
  return `scrypt$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const salt = Buffer.from(parts[1]!, 'base64url');
  const expected = Buffer.from(parts[2]!, 'base64url');
  if (salt.length === 0 || expected.length !== SCRYPT_KEY_LEN) {
    return false;
  }
  const actual = await scryptAsync(password, salt);
  return timingSafeEqual(actual, expected);
}

/**
 * Compute RFC 7636 S256 PKCE code challenge from code_verifier.
 */
export function computePkceS256Challenge(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

export function isValidPkceVerifier(codeVerifier: string): boolean {
  return PKCE_VERIFIER_RE.test(codeVerifier);
}

export function verifyPkceS256(codeVerifier: string, expectedChallenge: string): boolean {
  if (!isValidPkceVerifier(codeVerifier)) {
    return false;
  }
  const actual = Buffer.from(computePkceS256Challenge(codeVerifier), 'utf8');
  const expected = Buffer.from(expectedChallenge, 'utf8');
  if (actual.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(actual, expected);
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export interface WisleJwtClaims {
  sub: string;
  sid: string;
  spaceId: string;
  ae?: number;
  iss: string;
  jti: string;
  iat: number;
  exp: number;
}

export async function signAccessJwt(
  payload: { userId: string; sessionId: string; spaceId: string; authEpoch?: number },
  opts: { secret: string; issuer: string; ttlSec: number },
): Promise<string> {
  const key = new TextEncoder().encode(opts.secret);
  const jti = `jwt_${randomBytes(12).toString('hex')}`;
  const claims: Record<string, unknown> = {
    sid: payload.sessionId,
    spaceId: payload.spaceId,
  };
  if (typeof payload.authEpoch === 'number' && Number.isFinite(payload.authEpoch)) {
    claims.ae = Math.trunc(payload.authEpoch);
  }
  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuer(opts.issuer)
    .setSubject(payload.userId)
    .setJti(jti)
    .setIssuedAt()
    .setExpirationTime(`${opts.ttlSec}s`)
    .sign(key);
}

export async function verifyAccessJwt(
  token: string,
  opts: { secret: string; issuer: string },
): Promise<WisleJwtClaims> {
  const key = new TextEncoder().encode(opts.secret);
  const { payload } = await jwtVerify(token, key, {
    issuer: opts.issuer,
    algorithms: ['HS256'],
  });

  if (
    typeof payload.sub !== 'string' ||
    typeof payload.sid !== 'string' ||
    typeof payload.spaceId !== 'string' ||
    typeof payload.iss !== 'string' ||
    typeof payload.jti !== 'string' ||
    typeof payload.iat !== 'number' ||
    typeof payload.exp !== 'number'
  ) {
    throw new Error('Missing required JWT claims');
  }

  const ae =
    typeof payload.ae === 'number' && Number.isFinite(payload.ae)
      ? Math.trunc(payload.ae)
      : undefined;

  return {
    sub: payload.sub,
    sid: payload.sid,
    spaceId: payload.spaceId,
    ...(ae !== undefined ? { ae } : {}),
    iss: payload.iss,
    jti: payload.jti,
    iat: payload.iat,
    exp: payload.exp,
  };
}
