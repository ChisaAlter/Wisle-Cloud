// Shared secret-like string detection & redaction via canonical `dsh-shared/secret-redactor`.
import { createSecretRedactor, defaultSecretRedactor } from 'dsh-shared/secret-redactor';

const memoryRedactor = createSecretRedactor({ pool: defaultSecretRedactor.pool, profile: 'memory' });

/**
 * True when `value` contains token/key shapes, secret assignments, or embedded URL credentials.
 * @param {unknown} value
 */
export function containsSecretLike(value) {
  if (typeof value !== 'string' || !value) {
    return false;
  }
  return memoryRedactor.containsSecret(value, { profile: 'memory' });
}

/**
 * Redacts tokens, keys, credentialed URLs, and `password=`-style assignments via canonical `secret-redactor`.
 * @param {unknown} value
 */
export function redactSecretLike(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return memoryRedactor.redactText(value, { profile: 'memory' }).text;
}
