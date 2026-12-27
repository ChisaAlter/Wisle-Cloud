import { createHash } from 'node:crypto';
import net from 'node:net';
import type { Context } from 'hono';
import type { WisleCloudConfig } from '../config.js';
import { AppError } from './errors.js';
import type { AppEnv } from './http.js';
import { isPrivateOrReservedIp, parseIpv6ToBigInt } from './outbound-http.js';

export interface RateLimitRule {
  readonly limit: number;
  readonly windowMs: number;
}

const FIFTEEN_MINUTES_MS = 15 * 60_000;
const FIVE_MINUTES_MS = 5 * 60_000;

export const RATE_LIMIT_RULES = {
  loginAccountSource: { limit: 10, windowMs: FIFTEEN_MINUTES_MS },
  loginAccountFallback: { limit: 30, windowMs: FIFTEEN_MINUTES_MS },
  loginSource: { limit: 100, windowMs: FIFTEEN_MINUTES_MS },
  registerSource: { limit: 20, windowMs: FIFTEEN_MINUTES_MS },
  registerGlobalFallback: { limit: 300, windowMs: FIFTEEN_MINUTES_MS },
  changePasswordUser: { limit: 10, windowMs: FIFTEEN_MINUTES_MS },
  oauthTokenRefreshSession: { limit: 60, windowMs: FIVE_MINUTES_MS },
  oauthTokenSource: { limit: 600, windowMs: FIVE_MINUTES_MS },
  oidcTokenSource: { limit: 600, windowMs: FIVE_MINUTES_MS },
  adminAuthSource: { limit: 20, windowMs: FIFTEEN_MINUTES_MS },
  redeemUser: { limit: 10, windowMs: FIFTEEN_MINUTES_MS },
} as const satisfies Record<string, RateLimitRule>;

export type RateLimitScope =
  | 'login'
  | 'register'
  | 'password_change'
  | 'oauth_refresh'
  | 'oauth_token'
  | 'oidc_token'
  | 'admin_auth'
  | 'redeem'
  | 'password_hash';

export function createRateLimitError(retryAfterSec: number, scope: RateLimitScope): AppError {
  const safeSeconds = Math.max(1, Math.ceil(retryAfterSec));
  return new AppError({
    code: 'RATE_LIMITED',
    status: 429,
    retryable: true,
    message: `Too many attempts. Please retry in ${safeSeconds} seconds.`,
    details: {
      retryAfterSec: safeSeconds,
      scope,
    },
  });
}

export function hashRateLimitAccount(usernameOrEmail: string): string {
  return createHash('sha256')
    .update(usernameOrEmail.trim().toLowerCase(), 'utf8')
    .digest('hex');
}

export interface RateLimitCheckSpec {
  key: string;
  limit: number;
  windowMs: number;
  scope: RateLimitScope;
}

export interface RateLimitReservation {
  key: string;
  windowResetAtMs: number;
}

export type RateLimitConsumeResult =
  | { allowed: true; reservations: RateLimitReservation[] }
  | { allowed: false; retryAfterSec: number; scope: RateLimitScope };

export type RateLimitPeekResult =
  | { allowed: true }
  | { allowed: false; retryAfterSec: number; scope: RateLimitScope };

interface RateLimitEntry {
  count: number;
  limit: number;
  resetAtMs: number;
}

export interface FixedWindowRateLimiterOptions {
  enabled?: boolean;
  maxEntries?: number;
  now?: () => number;
}

/**
 * Process-local fixed-window rate limiter with bounded memory and lazy expiration.
 */
export class FixedWindowRateLimiter {
  readonly enabled: boolean;
  readonly maxEntries: number;
  private readonly now: () => number;
  private readonly entries = new Map<string, RateLimitEntry>();
  private warnedUntrustedProxy = false;

  constructor(options: FixedWindowRateLimiterOptions = {}) {
    this.enabled = options.enabled ?? true;
    this.maxEntries = Math.max(1, Math.trunc(options.maxEntries ?? 10_000));
    this.now = options.now ?? Date.now;
  }

  get size(): number {
    return this.entries.size;
  }

  warnUntrustedProxyOnce(): void {
    if (!this.enabled || this.warnedUntrustedProxy) {
      return;
    }
    this.warnedUntrustedProxy = true;
    console.warn(
      '[wisle-cloud] Received forwarded headers from a private/loopback peer while WISLE_TRUST_PROXY_HEADERS is disabled; client source is indistinguishable. Set WISLE_TRUST_PROXY_HEADERS=true behind a trusted reverse proxy.',
    );
  }

  private computeRetryAfterSec(resetAtMs: number, nowMs: number): number {
    return Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
  }

  private ensureCapacityForNewKey(nowMs: number): void {
    if (this.entries.size < this.maxEntries) {
      return;
    }

    for (const [key, entry] of this.entries) {
      if (entry.resetAtMs <= nowMs) {
        this.entries.delete(key);
      }
    }

    if (this.entries.size < this.maxEntries) {
      return;
    }

    const evictTarget = Math.max(1, Math.ceil(this.maxEntries * 0.1));
    let evicted = 0;

    // Prioritize evicting oldest non-limited entries first so active limits are preserved.
    for (const [key, entry] of this.entries) {
      if (evicted >= evictTarget) break;
      if (entry.count < entry.limit) {
        this.entries.delete(key);
        evicted += 1;
      }
    }

    // Only if all entries are already at/over limit, evict the oldest entries.
    if (evicted < evictTarget) {
      for (const key of this.entries.keys()) {
        if (evicted >= evictTarget) break;
        this.entries.delete(key);
        evicted += 1;
      }
    }
  }

  /**
   * Check all specs first; only increment if every spec is within its limit.
   */
  consumeAll(specs: readonly RateLimitCheckSpec[]): RateLimitConsumeResult {
    if (!this.enabled || specs.length === 0) {
      return { allowed: true, reservations: [] };
    }

    const nowMs = this.now();

    for (const spec of specs) {
      const existing = this.entries.get(spec.key);
      if (existing && existing.resetAtMs > nowMs && existing.count >= spec.limit) {
        return {
          allowed: false,
          retryAfterSec: this.computeRetryAfterSec(existing.resetAtMs, nowMs),
          scope: spec.scope,
        };
      }
    }

    const reservations: RateLimitReservation[] = [];
    for (const spec of specs) {
      const existing = this.entries.get(spec.key);
      if (!existing || existing.resetAtMs <= nowMs) {
        if (existing) {
          this.entries.delete(spec.key);
        }
        this.ensureCapacityForNewKey(nowMs);
        const resetAtMs = nowMs + spec.windowMs;
        this.entries.set(spec.key, {
          count: 1,
          limit: spec.limit,
          resetAtMs,
        });
        reservations.push({ key: spec.key, windowResetAtMs: resetAtMs });
      } else {
        existing.count += 1;
        existing.limit = spec.limit;
        reservations.push({ key: spec.key, windowResetAtMs: existing.resetAtMs });
      }
    }

    return { allowed: true, reservations };
  }

  consume(spec: RateLimitCheckSpec): RateLimitConsumeResult {
    return this.consumeAll([spec]);
  }

  refund(reservation: RateLimitReservation): void {
    if (!this.enabled) return;
    const nowMs = this.now();
    const existing = this.entries.get(reservation.key);
    if (!existing) return;
    if (existing.resetAtMs <= nowMs) {
      this.entries.delete(reservation.key);
      return;
    }
    if (existing.resetAtMs !== reservation.windowResetAtMs) {
      return;
    }
    existing.count -= 1;
    if (existing.count <= 0) {
      this.entries.delete(reservation.key);
    }
  }

  refundAll(reservations: readonly RateLimitReservation[]): void {
    for (const reservation of reservations) {
      this.refund(reservation);
    }
  }

  reset(key: string): void {
    if (!this.enabled) return;
    this.entries.delete(key);
  }

  check(spec: RateLimitCheckSpec): RateLimitPeekResult {
    if (!this.enabled) {
      return { allowed: true };
    }
    const nowMs = this.now();
    const existing = this.entries.get(spec.key);
    if (!existing) {
      return { allowed: true };
    }
    if (existing.resetAtMs <= nowMs) {
      this.entries.delete(spec.key);
      return { allowed: true };
    }
    if (existing.count >= spec.limit) {
      return {
        allowed: false,
        retryAfterSec: this.computeRetryAfterSec(existing.resetAtMs, nowMs),
        scope: spec.scope,
      };
    }
    return { allowed: true };
  }

  record(spec: Pick<RateLimitCheckSpec, 'key' | 'limit' | 'windowMs'>): void {
    if (!this.enabled) return;
    const nowMs = this.now();
    const existing = this.entries.get(spec.key);
    if (!existing || existing.resetAtMs <= nowMs) {
      if (existing) {
        this.entries.delete(spec.key);
      }
      this.ensureCapacityForNewKey(nowMs);
      this.entries.set(spec.key, {
        count: 1,
        limit: spec.limit,
        resetAtMs: nowMs + spec.windowMs,
      });
    } else {
      existing.count += 1;
      existing.limit = spec.limit;
    }
  }
}

export type ClientSource =
  | { kind: 'ip'; key: string }
  | {
      kind: 'indistinguishable';
      reason: 'untrusted_proxy' | 'invalid_forwarded' | 'missing_remote';
    };

type NormalizedIp =
  | { family: 4; ip: string }
  | { family: 6; ip: string; bigInt: bigint };

function stripBracketsAndZone(raw: string): string {
  let trimmed = raw.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  const zoneIdx = trimmed.indexOf('%');
  if (zoneIdx !== -1) {
    trimmed = trimmed.slice(0, zoneIdx);
  }
  return trimmed;
}

function normalizeIp(raw: string | undefined | null): NormalizedIp | null {
  if (!raw) return null;
  const cleaned = stripBracketsAndZone(raw);
  if (!cleaned) return null;

  const ipVersion = net.isIP(cleaned);
  if (ipVersion === 4) {
    return { family: 4, ip: cleaned };
  }

  if (ipVersion === 6) {
    const val = parseIpv6ToBigInt(cleaned);
    if (val === null) return null;
    // Unwrap IPv4-mapped IPv6 (::ffff:0:0/96) to canonical IPv4 before private-range checks.
    if ((val >> 32n) === 0xffffn) {
      const v4 = Number(val & 0xffffffffn);
      const ipv4 = `${(v4 >>> 24) & 0xff}.${(v4 >>> 16) & 0xff}.${(v4 >>> 8) & 0xff}.${v4 & 0xff}`;
      return { family: 4, ip: ipv4 };
    }
    return { family: 6, ip: cleaned.toLowerCase(), bigInt: val };
  }

  return null;
}

function formatSourceKey(normalized: NormalizedIp): string {
  if (normalized.family === 4) {
    return normalized.ip;
  }
  // Group IPv6 addresses by /64 prefix.
  const prefix64 = normalized.bigInt >> 64n;
  const g0 = Number((prefix64 >> 48n) & 0xffffn).toString(16);
  const g1 = Number((prefix64 >> 32n) & 0xffffn).toString(16);
  const g2 = Number((prefix64 >> 16n) & 0xffffn).toString(16);
  const g3 = Number(prefix64 & 0xffffn).toString(16);
  return `${g0}:${g1}:${g2}:${g3}::/64`;
}

export function resolveClientSource(
  c: Context<AppEnv>,
  config?: Pick<WisleCloudConfig, 'trustProxyHeaders'>,
  rateLimiter?: FixedWindowRateLimiter,
): ClientSource {
  const remote = normalizeIp(c.env?.incoming?.socket?.remoteAddress);
  if (!remote) {
    return { kind: 'indistinguishable', reason: 'missing_remote' };
  }

  const xff = c.req.header('x-forwarded-for')?.trim();
  const xRealIp = c.req.header('x-real-ip')?.trim();
  const forwarded = c.req.header('forwarded')?.trim();
  const hasForwardedHeaders = Boolean(xff || xRealIp || forwarded);

  if (!config?.trustProxyHeaders) {
    if (!isPrivateOrReservedIp(remote.ip)) {
      return { kind: 'ip', key: formatSourceKey(remote) };
    }
    if (!hasForwardedHeaders) {
      return { kind: 'ip', key: formatSourceKey(remote) };
    }
    rateLimiter?.warnUntrustedProxyOnce();
    return { kind: 'indistinguishable', reason: 'untrusted_proxy' };
  }

  if (!hasForwardedHeaders) {
    return { kind: 'ip', key: formatSourceKey(remote) };
  }

  let candidate: string | undefined;
  if (xff) {
    const parts = xff.split(',');
    candidate = parts[parts.length - 1]?.trim();
  } else if (xRealIp) {
    candidate = xRealIp;
  }

  const normalizedCandidate = normalizeIp(candidate);
  if (!normalizedCandidate) {
    return { kind: 'indistinguishable', reason: 'invalid_forwarded' };
  }
  return { kind: 'ip', key: formatSourceKey(normalizedCandidate) };
}

function isLoopbackHost(rawHost: string): boolean {
  const cleaned = stripBracketsAndZone(rawHost).toLowerCase();
  if (!cleaned) return false;
  if (cleaned === 'localhost' || cleaned === '::1') {
    return true;
  }
  const normalized = normalizeIp(cleaned);
  if (!normalized) return false;
  if (normalized.family === 4) {
    return normalized.ip.startsWith('127.');
  }
  return normalized.bigInt === 1n;
}

export function warnIfProxyTrustMisconfiguredOnStartup(
  config: Pick<WisleCloudConfig, 'rateLimitEnabled' | 'trustProxyHeaders' | 'publicOrigin' | 'host'>,
): void {
  if (!config.rateLimitEnabled || config.trustProxyHeaders || !config.publicOrigin) {
    return;
  }
  if (!isLoopbackHost(config.host)) {
    return;
  }
  let parsed: URL;
  try {
    parsed = new URL(config.publicOrigin);
  } catch {
    return;
  }
  if (isLoopbackHost(parsed.hostname)) {
    return;
  }
  console.warn(
    '[wisle-cloud] Rate limiting is enabled with a non-loopback publicOrigin on a loopback bind host while WISLE_TRUST_PROXY_HEADERS is disabled. Set WISLE_TRUST_PROXY_HEADERS=true behind a trusted reverse proxy so client sources can be distinguished.',
  );
}
