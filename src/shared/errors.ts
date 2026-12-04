export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'AUTH_INVALID_CREDENTIALS'
  | 'AUTH_PKCE_INVALID'
  | 'AUTH_TOKEN_EXPIRED'
  | 'AUTH_FORBIDDEN'
  | 'RBAC_SPACE_ACCESS_DENIED'
  | 'CREDENTIAL_NOT_FOUND'
  | 'CREDENTIAL_DECRYPT_FAILED'
  | 'CREDENTIAL_LEASE_TIMEOUT'
  | 'CREDENTIAL_REAUTH_REQUIRED'
  | 'MODEL_ROUTE_UNAVAILABLE'
  | 'MODEL_FALLBACK_BLOCKED'
  | 'DEVICE_NOT_FOUND'
  | 'DEVICE_REVOKED'
  | 'DEVICE_VERSION_TOO_OLD'
  | 'DEVICE_OFFLINE'
  | 'DEVICE_TRUST_DENIED'
  | 'DEVICE_RPC_CANCELLED'
  | 'RUNTIME_UNAVAILABLE'
  | 'HANDOFF_NOT_FOUND'
  | 'BUNDLE_NOT_FOUND'
  | 'QUOTA_EXCEEDED'
  | 'SUBSCRIPTION_REQUIRED'
  | 'PLAN_LIMIT_EXCEEDED'
  | 'GITHUB_APP_NOT_INSTALLED'
  | 'RATE_LIMITED'
  | 'INTERNAL_ERROR';

export interface AppErrorOptions {
  code: ErrorCode;
  status: number;
  message: string;
  retryable?: boolean;
  details?: Record<string, unknown>;
}

/**
 * Typed domain error mapped directly to the frozen Wisle-Cloud REST error envelope.
 */
export class AppError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly retryable: boolean;
  readonly details?: Record<string, unknown>;

  constructor(options: AppErrorOptions) {
    super(options.message);
    this.name = 'AppError';
    this.code = options.code;
    this.status = options.status;
    this.retryable = options.retryable ?? false;
    this.details = options.details;
  }
}
