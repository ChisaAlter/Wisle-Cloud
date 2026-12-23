import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { AppError } from '../../shared/errors.js';

export const DEFAULT_CREDENTIAL_KEY_VERSION = 1;
const DEK_BYTES = 32;
const GCM_IV_BYTES = 12;

export interface EncryptedBlob {
  ciphertext: string;
  iv: string;
  authTag: string;
  dekWrapped?: string | null;
  dekIv?: string | null;
  dekAuthTag?: string | null;
  keyVersion?: number | null;
}

export interface EnvelopeEncryptedBlob extends EncryptedBlob {
  dekWrapped: string;
  dekIv: string;
  dekAuthTag: string;
  keyVersion: number;
}

export interface AadContext {
  credentialId: string;
  scope: string;
  ownerUserId: string;
  spaceId: string | null;
}

function buildAad(ctx: AadContext): Buffer {
  return Buffer.from(
    `${ctx.credentialId}:${ctx.scope}:${ctx.ownerUserId}:${ctx.spaceId ?? ''}`,
    'utf8',
  );
}

function buildDekAad(ctx: AadContext, keyVersion: number): Buffer {
  return Buffer.from(
    `dek:v${keyVersion}:${ctx.credentialId}:${ctx.scope}:${ctx.ownerUserId}:${ctx.spaceId ?? ''}`,
    'utf8',
  );
}

/**
 * Direct AES-256-GCM encryption under the master key with AAD binding.
 * Retained for legacy callers (`auth`, `federation`, `mcp-oauth`) and backward-compatible tests.
 */
export function encryptCredentialPayload(
  masterKey: Buffer,
  payload: unknown,
  ctx: AadContext,
): EncryptedBlob {
  const iv = randomBytes(GCM_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv);
  cipher.setAAD(buildAad(ctx));
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ciphertext: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

/**
 * Mode A Envelope KMS encryption:
 * - Generates a fresh 256-bit (32-byte) random per-credential DEK.
 * - Encrypts the credential payload with AES-256-GCM under the DEK with AAD binding.
 * - Wraps the DEK with AES-256-GCM under the master key (KEK) with versioned AAD binding.
 */
export function encryptCredentialEnvelope(
  masterKey: Buffer,
  payload: unknown,
  ctx: AadContext,
  keyVersion: number = DEFAULT_CREDENTIAL_KEY_VERSION,
): EnvelopeEncryptedBlob {
  const dek = randomBytes(DEK_BYTES);
  try {
    const iv = randomBytes(GCM_IV_BYTES);
    const dataCipher = createCipheriv('aes-256-gcm', dek, iv);
    dataCipher.setAAD(buildAad(ctx));
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const encrypted = Buffer.concat([dataCipher.update(plaintext), dataCipher.final()]);
    const authTag = dataCipher.getAuthTag();

    const dekIv = randomBytes(GCM_IV_BYTES);
    const wrapCipher = createCipheriv('aes-256-gcm', masterKey, dekIv);
    wrapCipher.setAAD(buildDekAad(ctx, keyVersion));
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const dekAuthTag = wrapCipher.getAuthTag();

    return {
      ciphertext: encrypted.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      dekWrapped: wrappedDek.toString('base64'),
      dekIv: dekIv.toString('base64'),
      dekAuthTag: dekAuthTag.toString('base64'),
      keyVersion,
    };
  } finally {
    dek.fill(0);
  }
}

/**
 * Decrypts either a Mode A envelope-encrypted credential (when `dekWrapped` is present)
 * or a legacy directly-encrypted credential (when `dekWrapped` is null/undefined).
 */
export function decryptCredentialPayload<T>(
  masterKey: Buffer,
  blob: EncryptedBlob,
  ctx: AadContext,
): T {
  try {
    const hasDekWrapped = typeof blob.dekWrapped === 'string' && blob.dekWrapped.length > 0;
    const hasDekIv = typeof blob.dekIv === 'string' && blob.dekIv.length > 0;
    const hasDekAuthTag = typeof blob.dekAuthTag === 'string' && blob.dekAuthTag.length > 0;

    if (hasDekWrapped || hasDekIv || hasDekAuthTag) {
      if (!hasDekWrapped || !hasDekIv || !hasDekAuthTag) {
        throw new Error('Incomplete DEK envelope fields');
      }
      const keyVersion =
        typeof blob.keyVersion === 'number' &&
        Number.isInteger(blob.keyVersion) &&
        blob.keyVersion >= 1
          ? blob.keyVersion
          : DEFAULT_CREDENTIAL_KEY_VERSION;

      const unwrapDecipher = createDecipheriv(
        'aes-256-gcm',
        masterKey,
        Buffer.from(blob.dekIv as string, 'base64'),
      );
      unwrapDecipher.setAAD(buildDekAad(ctx, keyVersion));
      unwrapDecipher.setAuthTag(Buffer.from(blob.dekAuthTag as string, 'base64'));
      const dek = Buffer.concat([
        unwrapDecipher.update(Buffer.from(blob.dekWrapped as string, 'base64')),
        unwrapDecipher.final(),
      ]);
      try {
        if (dek.length !== DEK_BYTES) {
          throw new Error('Invalid unwrapped DEK length');
        }
        const dataDecipher = createDecipheriv(
          'aes-256-gcm',
          dek,
          Buffer.from(blob.iv, 'base64'),
        );
        dataDecipher.setAAD(buildAad(ctx));
        dataDecipher.setAuthTag(Buffer.from(blob.authTag, 'base64'));
        const decrypted = Buffer.concat([
          dataDecipher.update(Buffer.from(blob.ciphertext, 'base64')),
          dataDecipher.final(),
        ]);
        return JSON.parse(decrypted.toString('utf8')) as T;
      } finally {
        dek.fill(0);
      }
    }

    const decipher = createDecipheriv(
      'aes-256-gcm',
      masterKey,
      Buffer.from(blob.iv, 'base64'),
    );
    decipher.setAAD(buildAad(ctx));
    decipher.setAuthTag(Buffer.from(blob.authTag, 'base64'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(blob.ciphertext, 'base64')),
      decipher.final(),
    ]);
    return JSON.parse(decrypted.toString('utf8')) as T;
  } catch {
    throw new AppError({
      code: 'CREDENTIAL_DECRYPT_FAILED',
      status: 500,
      message: 'Failed to decrypt credential vault entry',
    });
  }
}

export function maskSecretPreview(secretValue: string): string {
  const trimmed = secretValue.trim();
  if (trimmed.length <= 6) {
    return '***';
  }
  const prefix = trimmed.slice(0, Math.min(3, trimmed.length - 4));
  const suffix = trimmed.slice(-4);
  return `${prefix}...${suffix}`;
}
