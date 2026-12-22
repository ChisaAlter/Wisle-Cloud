export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'CONFLICT'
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
  | 'SESSION_MATERIALIZE_FAILED'
  | 'VERIFICATION_FAILED'
  | 'INTERNAL_AUTH_REQUIRED'
  | 'IDEMPOTENCY_DIGEST_MISMATCH'
  | 'SWITCH_ALREADY_COMMITTED'
  | 'STALE_LEASE_EPOCH'
  | 'SWITCH_NOT_FOUND'
  | 'SWITCH_INVALID_STATE'
  | 'BOT_SWITCH_BLOCKED_ACTIVE_GROUP'
  | 'BOT_SWITCH_BLOCKED_ACTIVE_WORKER'
  | 'BOT_SWITCH_BLOCKED_ACTIVE_SIDE_CHAT'
  | 'BOT_SWITCH_BLOCKED_UNSUPPORTED_CONSUMER'
  | 'BOT_SWITCH_BLOCKED_PLAINTEXT_SECRET'
  | 'APPROVAL_ALREADY_CONSUMED'
  | 'APPROVAL_ACTION_DIGEST_MISMATCH'
  | 'APPROVAL_EXPIRED'
  | 'STANDING_GRANT_REVOKED'
  | 'GROUP_DELIVERY_DUPLICATE'
  | 'FAILOVER_DISABLED'
  | 'FAILOVER_GRACE_NOT_ELAPSED'
  | 'FAILOVER_POLICY_CONFLICT'
  | 'CHANNEL_NOT_TAKEOVER_ELIGIBLE'
  | 'OUTBOUND_PENDING_RECONCILE'
  | 'HANDOFF_NOT_FOUND'
  | 'BUNDLE_NOT_FOUND'
  | 'QUOTA_EXCEEDED'
  | 'SUBSCRIPTION_REQUIRED'
  | 'PLAN_LIMIT_EXCEEDED'
  | 'BILLING_DISABLED'
  | 'PAID_BILLING_DISABLED'
  | 'CLOUD_SANDBOX_DISABLED'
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
