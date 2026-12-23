import { eq } from 'drizzle-orm';
import { z } from 'zod';
import type { SqliteDb } from '../../db/index.js';
import { accountE2eeVaults } from '../../db/schema.js';
import { isStrictBase64 } from '../../shared/base64.js';
import { AppError } from '../../shared/errors.js';
import {
  assertVerifiedAccountHubSpaceId,
  isPlainObject,
  matchesIfMatchHeader,
  sha256Hex,
  type AccountHubSpaceResolver,
} from './profile-service.js';

export const DEFAULT_MAX_E2EE_VAULT_BYTES = 1024 * 1024; // 1 MiB

function isValidBase64OrUrl(value: string): boolean {
  if (isStrictBase64(value)) return true;
  const len = value.length;
  if (len === 0 || len % 4 === 1) return false;
  let end = len;
  if (value.charCodeAt(end - 1) === 61) end -= 1;
  if (end > 0 && value.charCodeAt(end - 1) === 61) end -= 1;
  if (end === 0) return false;
  for (let i = 0; i < end; i += 1) {
    const c = value.charCodeAt(i);
    const ok =
      (c >= 65 && c <= 90) || // A-Z
      (c >= 97 && c <= 122) || // a-z
      (c >= 48 && c <= 57) || // 0-9
      c === 45 || // -
      c === 95; // _
    if (!ok) return false;
  }
  return true;
}

const E2eeVaultKdfSchema = z
  .object({
    algorithm: z.string().trim().min(1).max(64),
    saltB64: z
      .string()
      .min(1)
      .max(256)
      .refine(isValidBase64OrUrl, 'kdf.saltB64 must be valid base64'),
    memoryKiB: z.number().int().positive().max(4 * 1024 * 1024).optional(),
    iterations: z.number().int().positive().max(10_000_000).optional(),
    parallelism: z.number().int().positive().max(128).optional(),
    hash: z.string().trim().min(1).max(64).optional(),
  })
  .passthrough();

export const E2eeVaultEnvelopeSchema = z.object({
  version: z.literal(1),
  kdf: E2eeVaultKdfSchema,
  cipher: z.literal('aes-256-gcm'),
  ivB64: z.string().min(1).max(128).refine(isValidBase64OrUrl, 'ivB64 must be valid base64'),
  ciphertextB64: z
    .string()
    .min(1)
    .refine(isValidBase64OrUrl, 'ciphertextB64 must be valid base64'),
  tagB64: z.string().min(1).max(128).refine(isValidBase64OrUrl, 'tagB64 must be valid base64'),
  aad: z.string().min(1).max(256),
  prfExtension: z.unknown().nullable().optional(),
  updatedAtMs: z.number().int().nonnegative().optional(),
});

export type E2eeVaultEnvelope = z.infer<typeof E2eeVaultEnvelopeSchema>;

export interface AccountE2eeVaultServiceOptions {
  resolveVerifiedAccountHubSpaceId?: AccountHubSpaceResolver;
  maxVaultBytes?: number;
  now?: () => number;
}

export interface AccountE2eeVaultRecord {
  spaceId: string;
  version: number;
  etag: string;
  byteSize: number;
  updatedAtMs: number;
  envelope: E2eeVaultEnvelope;
}

function computeVaultEtag(spaceId: string, version: number, envelopeJson: string): string {
  const digest = sha256Hex(`${spaceId}\0e2ee-vault\0v${version}\0${envelopeJson}`).slice(0, 32);
  return `"vault-v${version}-${digest}"`;
}

/**
 * Plane B Mode B Zero-Knowledge E2EE Vault service (`account_e2ee_vaults`).
 *
 * - Strictly pinned to the caller's verified single-owner personal `accountHubSpaceId`.
 * - Validates opaque ciphertext envelope structure and 1 MiB size bound ONLY; zero server decryption.
 * - Enforces strong SHA-256 ETag CAS (`If-Match` -> 412 `ETAG_CONFLICT`).
 */
export class AccountE2eeVaultService {
  readonly maxVaultBytes: number;
  private readonly resolveHubSpaceId?: AccountHubSpaceResolver;
  private readonly now: () => number;

  constructor(
    private readonly db: SqliteDb,
    options: AccountE2eeVaultServiceOptions = {},
  ) {
    this.resolveHubSpaceId = options.resolveVerifiedAccountHubSpaceId;
    this.maxVaultBytes =
      typeof options.maxVaultBytes === 'number' && options.maxVaultBytes > 0
        ? Math.trunc(options.maxVaultBytes)
        : DEFAULT_MAX_E2EE_VAULT_BYTES;
    this.now = options.now ?? (() => Date.now());
  }

  getVault(actorUserId: string, spaceId: string): AccountE2eeVaultRecord {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );

    const row = this.db
      .select()
      .from(accountE2eeVaults)
      .where(eq(accountE2eeVaults.spaceId, verifiedSpaceId))
      .get();

    if (!row) {
      throw new AppError({
        code: 'NOT_FOUND',
        status: 404,
        message: 'Account E2EE vault has not been initialized',
      });
    }

    const envelope = E2eeVaultEnvelopeSchema.parse(JSON.parse(row.envelopeJson));
    return {
      spaceId: row.spaceId,
      version: row.version,
      etag: row.etag,
      byteSize: row.byteSize,
      updatedAtMs: row.updatedAtMs,
      envelope,
    };
  }

  putVault(
    actorUserId: string,
    spaceId: string,
    rawInput: unknown,
    options: { ifMatch?: string | null } = {},
  ): AccountE2eeVaultRecord {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );

    // Accept either direct opaque envelope body (Contract §3.10.3) or `{ envelope: ... }`.
    const candidate =
      isPlainObject(rawInput) && !('version' in rawInput) && isPlainObject(rawInput.envelope)
        ? rawInput.envelope
        : rawInput;

    const parsed = E2eeVaultEnvelopeSchema.parse(candidate);
    const nowMs = this.now();
    const normalizedEnvelope: E2eeVaultEnvelope = {
      ...parsed,
      prfExtension: parsed.prfExtension ?? null,
      updatedAtMs: parsed.updatedAtMs ?? nowMs,
    };

    const envelopeJson = JSON.stringify(normalizedEnvelope);
    const byteSize = Buffer.byteLength(envelopeJson, 'utf8');
    if (byteSize > this.maxVaultBytes) {
      throw new AppError({
        code: 'FILE_TOO_LARGE',
        status: 413,
        message: `Account E2EE vault payload exceeds limit of ${this.maxVaultBytes} bytes`,
      });
    }

    return this.db.transaction((tx) => {
      const existing = tx
        .select()
        .from(accountE2eeVaults)
        .where(eq(accountE2eeVaults.spaceId, verifiedSpaceId))
        .get();

      const currentEtag = existing?.etag ?? null;
      if (!matchesIfMatchHeader(options.ifMatch, currentEtag)) {
        throw new AppError({
          code: 'ETAG_CONFLICT',
          status: 412,
          message: 'Account E2EE vault ETag precondition failed',
          details: { currentEtag },
        });
      }

      const nextVersion = existing ? existing.version + 1 : 1;
      const nextEtag = computeVaultEtag(verifiedSpaceId, nextVersion, envelopeJson);

      if (existing) {
        tx.update(accountE2eeVaults)
          .set({
            ownerUserId: actorUserId,
            version: nextVersion,
            etag: nextEtag,
            envelopeJson,
            byteSize,
            updatedAtMs: nowMs,
          })
          .where(eq(accountE2eeVaults.spaceId, verifiedSpaceId))
          .run();
      } else {
        tx.insert(accountE2eeVaults)
          .values({
            spaceId: verifiedSpaceId,
            ownerUserId: actorUserId,
            version: nextVersion,
            etag: nextEtag,
            envelopeJson,
            byteSize,
            createdAtMs: nowMs,
            updatedAtMs: nowMs,
          })
          .run();
      }

      return {
        spaceId: verifiedSpaceId,
        version: nextVersion,
        etag: nextEtag,
        byteSize,
        updatedAtMs: nowMs,
        envelope: normalizedEnvelope,
      };
    });
  }
}
