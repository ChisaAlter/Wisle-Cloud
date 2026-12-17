'use strict';
/* global module, require */

/**
 * CommonJS facade for `vendor/dsh-shared/lib/secret-redactor.mjs`.
 * Node >= 24 (`package.json#engines.node`) synchronously loads ESM via `require()`,
 * giving Electron main (`src/main/`), shared modules (`src/shared/`), and CJS tests
 * the exact same singleton active secret pool and engine instance as ESM plugins.
 */
const mod = require('./secret-redactor.mjs');

module.exports = {
  REDACTED_MARKER: mod.REDACTED_MARKER,
  REDACTION_FAILURE_TEXT: mod.REDACTION_FAILURE_TEXT,
  MIN_ACTIVE_SECRET_LENGTH: mod.MIN_ACTIVE_SECRET_LENGTH,
  REDACTION_PROFILES: mod.REDACTION_PROFILES,
  DEFAULT_REDACTION_PROFILE: mod.DEFAULT_REDACTION_PROFILE,
  SECRET_KEY_NAME_RE: mod.SECRET_KEY_NAME_RE,
  SECRET_TOKEN_PATTERNS: mod.SECRET_TOKEN_PATTERNS,
  CREDENTIAL_URL_PATTERNS: mod.CREDENTIAL_URL_PATTERNS,
  SECRET_ASSIGNMENT_PATTERN: mod.SECRET_ASSIGNMENT_PATTERN,
  isBenignIdentifier: mod.isBenignIdentifier,
  deriveSecretVariants: mod.deriveSecretVariants,
  createSecretPool: mod.createSecretPool,
  createSecretRedactor: mod.createSecretRedactor,
  defaultSecretRedactor: mod.defaultSecretRedactor,
  registerActiveSecret: mod.registerActiveSecret,
  unregisterActiveSecret: mod.unregisterActiveSecret,
  redactText: mod.redactText,
  redactValue: mod.redactValue,
  containsSecret: mod.containsSecret,
};
