import { createHash, timingSafeEqual } from 'node:crypto';
import { and, asc, eq } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { accountProfileDomains, spaceMembers, spaces } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';

export const ACCOUNT_PROFILE_DOMAIN_RE = /^[a-z][a-z0-9_-]{0,63}$/;
export const STANDARD_ACCOUNT_PROFILE_DOMAINS = [
  'settings',
  'keybindings',
  'skills',
  'plugins',
  'mcp',
  'routing',
] as const;
export const DEFAULT_MAX_PROFILE_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export type AccountHubSpaceResolver = (userId: string) => string | null;

export interface AccountProfileSyncServiceOptions {
  resolveVerifiedAccountHubSpaceId?: AccountHubSpaceResolver;
  maxPayloadBytes?: number;
  now?: () => number;
}

export interface AccountProfileDomainRecord {
  spaceId: string;
  domain: string;
  version: number;
  etag: string;
  schemaVersion: number;
  updatedAtMs: number;
  payload: Record<string, unknown>;
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Query the caller's verified single-owner personal Account Hub Space directly from SQLite.
 * Strictly requires `kind === 'personal' && ownerUserId === userId && role === 'owner'`.
 * Never falls back to team spaces or spaces owned by other users.
 */
export function queryVerifiedAccountHubSpaceId(db: SqliteDb, userId: string): string | null {
  const cleanUserId = typeof userId === 'string' ? userId.trim() : '';
  if (!cleanUserId) return null;
  const row = db
    .select({ id: spaces.id })
    .from(spaces)
    .innerJoin(spaceMembers, eq(spaceMembers.spaceId, spaces.id))
    .where(
      and(
        eq(spaces.kind, 'personal'),
        eq(spaces.ownerUserId, cleanUserId),
        eq(spaceMembers.userId, cleanUserId),
        eq(spaceMembers.role, 'owner'),
      ),
    )
    .orderBy(asc(spaces.createdAtMs), asc(spaces.id))
    .get();
  return row?.id ?? null;
}

/**
 * Enforce strict Personal Account Hub Space guard (fail-closed with 403 FORBIDDEN).
 */
export function assertVerifiedAccountHubSpaceId(
  db: SqliteDb,
  actorUserId: string,
  spaceId: string,
  resolver?: AccountHubSpaceResolver,
): string {
  const cleanSpaceId = typeof spaceId === 'string' ? spaceId.trim() : '';
  const verifiedHubId = resolver
    ? resolver(actorUserId)
    : queryVerifiedAccountHubSpaceId(db, actorUserId);
  if (!cleanSpaceId || !verifiedHubId || cleanSpaceId !== verifiedHubId) {
    throw new AppError({
      code: 'FORBIDDEN',
      status: 403,
      message: 'Access denied: space is not your verified personal Account Hub space',
    });
  }
  return verifiedHubId;
}

/**
 * Evaluate RFC 7232 `If-Match` precondition against the current strong ETag (or `null` if absent).
 */
export function matchesIfMatchHeader(
  ifMatchHeader: string | undefined | null,
  currentEtag: string | null,
): boolean {
  if (ifMatchHeader === undefined || ifMatchHeader === null) {
    return true;
  }
  const trimmed = ifMatchHeader.trim();
  if (!trimmed) {
    return true;
  }
  if (trimmed === '*') {
    return currentEtag !== null;
  }
  if (currentEtag === null) {
    return false;
  }

  const candidates: string[] = [];
  let i = 0;
  while (i < trimmed.length) {
    while (i < trimmed.length && (trimmed[i] === ' ' || trimmed[i] === '\t' || trimmed[i] === ',')) {
      i += 1;
    }
    if (i >= trimmed.length) break;
    if (trimmed[i] === '"') {
      const start = i;
      i += 1;
      while (i < trimmed.length && trimmed[i] !== '"') {
        i += 1;
      }
      if (i < trimmed.length) i += 1;
      candidates.push(trimmed.slice(start, i));
    } else {
      const start = i;
      while (i < trimmed.length && trimmed[i] !== ',') {
        i += 1;
      }
      candidates.push(trimmed.slice(start, i).trim());
    }
  }

  for (const tag of candidates) {
    if (!tag || tag.startsWith('W/') || tag.startsWith('w/')) continue;
    if (tag === currentEtag) {
      return true;
    }
  }
  return false;
}

export function normalizeAccountProfileDomain(rawDomain: string): string {
  const clean = typeof rawDomain === 'string' ? rawDomain.trim() : '';
  if (!ACCOUNT_PROFILE_DOMAIN_RE.test(clean)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid account-profile domain: ${clean || 'empty'}`,
    });
  }
  return clean;
}

function computeProfileEtag(
  spaceId: string,
  domain: string,
  version: number,
  payloadJson: string,
): string {
  const digest = sha256Hex(`${spaceId}\0${domain}\0v${version}\0${payloadJson}`).slice(0, 32);
  return `"prof-v${version}-${digest}"`;
}

function extractSchemaVersion(payload: Record<string, unknown>): number {
  const raw = payload.schemaVersion;
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= 1000) {
    return raw;
  }
  return 1;
}

function parseStoredPayload(payloadJson: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(payloadJson);
  if (!isPlainObject(parsed)) {
    throw new AppError({
      code: 'INTERNAL_ERROR',
      status: 500,
      message: 'Stored account profile payload is corrupted',
    });
  }
  return parsed;
}

/**
 * Plane B Companion Account Profile Sync service (`account_profile_domains`).
 *
 * - Strictly pinned to the caller's verified single-owner personal `accountHubSpaceId`.
 * - Preserves explicit `null` property tombstones verbatim.
 * - Enforces strong SHA-256 ETag CAS (`If-Match` -> 412 `ETAG_CONFLICT`) and 1 MiB payload cap.
 */
export class AccountProfileSyncService {
  readonly maxPayloadBytes: number;
  private readonly resolveHubSpaceId?: AccountHubSpaceResolver;
  private readonly now: () => number;

  constructor(
    private readonly db: SqliteDb,
    options: AccountProfileSyncServiceOptions = {},
  ) {
    this.resolveHubSpaceId = options.resolveVerifiedAccountHubSpaceId;
    this.maxPayloadBytes =
      typeof options.maxPayloadBytes === 'number' && options.maxPayloadBytes > 0
        ? Math.trunc(options.maxPayloadBytes)
        : DEFAULT_MAX_PROFILE_PAYLOAD_BYTES;
    this.now = options.now ?? (() => Date.now());
  }

  getDomain(actorUserId: string, spaceId: string, rawDomain: string): AccountProfileDomainRecord {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );
    const domain = normalizeAccountProfileDomain(rawDomain);

    const row = this.db
      .select()
      .from(accountProfileDomains)
      .where(
        and(
          eq(accountProfileDomains.spaceId, verifiedSpaceId),
          eq(accountProfileDomains.domain, domain),
        ),
      )
      .get();

    if (!row) {
      throw new AppError({
        code: 'NOT_FOUND',
        status: 404,
        message: `Account profile domain '${domain}' has not been initialized`,
      });
    }

    return {
      spaceId: row.spaceId,
      domain: row.domain,
      version: row.version,
      etag: row.etag,
      schemaVersion: row.schemaVersion,
      updatedAtMs: row.updatedAtMs,
      payload: parseStoredPayload(row.payloadJson),
    };
  }

  putDomain(
    actorUserId: string,
    spaceId: string,
    rawDomain: string,
    payload: unknown,
    options: { ifMatch?: string | null; schemaVersion?: number } = {},
  ): AccountProfileDomainRecord {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );
    const domain = normalizeAccountProfileDomain(rawDomain);

    if (!isPlainObject(payload)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Account profile payload must be a JSON object',
      });
    }

    // Serialize verbatim so explicit `null` property tombstones are preserved intact.
    const payloadJson = JSON.stringify(payload);
    const byteSize = Buffer.byteLength(payloadJson, 'utf8');
    if (byteSize > this.maxPayloadBytes) {
      throw new AppError({
        code: 'FILE_TOO_LARGE',
        status: 413,
        message: `Account profile payload exceeds limit of ${this.maxPayloadBytes} bytes`,
      });
    }

    const schemaVersion =
      typeof options.schemaVersion === 'number' &&
      Number.isInteger(options.schemaVersion) &&
      options.schemaVersion >= 1
        ? options.schemaVersion
        : extractSchemaVersion(payload);

    return this.db.transaction((tx) => {
      const existing = tx
        .select()
        .from(accountProfileDomains)
        .where(
          and(
            eq(accountProfileDomains.spaceId, verifiedSpaceId),
            eq(accountProfileDomains.domain, domain),
          ),
        )
        .get();

      const currentEtag = existing?.etag ?? null;
      if (!matchesIfMatchHeader(options.ifMatch, currentEtag)) {
        throw new AppError({
          code: 'ETAG_CONFLICT',
          status: 412,
          message: 'Account profile ETag precondition failed',
          details: { currentEtag },
        });
      }

      const nowMs = this.now();
      const nextVersion = existing ? existing.version + 1 : 1;
      const nextEtag = computeProfileEtag(verifiedSpaceId, domain, nextVersion, payloadJson);

      if (existing) {
        tx.update(accountProfileDomains)
          .set({
            ownerUserId: actorUserId,
            version: nextVersion,
            etag: nextEtag,
            schemaVersion,
            payloadJson,
            byteSize,
            updatedAtMs: nowMs,
          })
          .where(
            and(
              eq(accountProfileDomains.spaceId, verifiedSpaceId),
              eq(accountProfileDomains.domain, domain),
            ),
          )
          .run();
      } else {
        tx.insert(accountProfileDomains)
          .values({
            spaceId: verifiedSpaceId,
            domain,
            ownerUserId: actorUserId,
            version: nextVersion,
            etag: nextEtag,
            schemaVersion,
            payloadJson,
            byteSize,
            createdAtMs: nowMs,
            updatedAtMs: nowMs,
          })
          .run();
      }

      return {
        spaceId: verifiedSpaceId,
        domain,
        version: nextVersion,
        etag: nextEtag,
        schemaVersion,
        updatedAtMs: nowMs,
        payload: parseStoredPayload(payloadJson),
      };
    });
  }
}
