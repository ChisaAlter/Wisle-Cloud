import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { AppError } from '../../shared/errors.js';

export interface EncryptedBlob {
  ciphertext: string;
  iv: string;
  authTag: string;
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

/**
 * Encrypt sensitive credential payload using AES-256-GCM with an independent master key and AAD binding.
 */
export function encryptCredentialPayload(
  masterKey: Buffer,
  payload: unknown,
  ctx: AadContext,
): EncryptedBlob {
  const iv = randomBytes(12);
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

export function decryptCredentialPayload<T>(
  masterKey: Buffer,
  blob: EncryptedBlob,
  ctx: AadContext,
): T {
  try {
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
