import { randomBytes, timingSafeEqual } from 'node:crypto';
import { and, desc, eq, gt, inArray, isNotNull, isNull, lte, notInArray, or } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  authPkceCodes,
  authRefreshRotations,
  authSessions,
  externalOAuthStates,
  mcpOAuthStates,
  oidcIdpCodes,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { AuthMethod, AuthProvenance } from '../../shared/http.js';
import {
  createRateLimitError,
  FixedWindowRateLimiter,
  hashRateLimitAccount,
  RATE_LIMIT_RULES,
  type ClientSource,
  type RateLimitCheckSpec,
} from '../../shared/rate-limit.js';
import {
  decryptCredentialPayload,
  encryptCredentialPayload,
  type EncryptedBlob,
} from '../credentials/crypto.js';
import { IdentityService, toUserSummary, type SpaceSummary, type UserSummary } from '../identity/service.js';
import {
  hashPassword,
  sha256Hex,
  signAccessJwt,
  verifyAccessJwt,
  verifyPassword,
  verifyPkceS256,
} from './crypto.js';
import { isDataPlaneJwt } from './data-plane-token.js';

export interface TokenPairResult {
  tokenType: 'Bearer';
  accessToken: string;
  refreshToken: string;
  expiresInSec: number;
  expiresAtMs: number;
  accountHubSpaceId: string | null;
  user: UserSummary;
  defaultSpace: SpaceSummary;
  spaces?: SpaceSummary[];
}

export interface AuthGcResult {
  externalOAuthStates: number;
  mcpOAuthStates: number;
  pkceCodes: number;
  oidcIdpCodes: number;
  refreshRotations: number;
  authSessions: number;
  total: number;
}

export interface GithubProfile {
  id: string;
  login: string;
  email: string;
  emailVerified?: boolean;
  name?: string;
}

export type GithubCodeExchanger = (code: string) => Promise<GithubProfile>;

export type SessionKind = 'user' | 'runner';

export interface ActiveUserSessionView {
  id: string;
  isCurrent: boolean;
  createdAtMs: number;
  expiresAtMs: number;
  authProvider: string;
}

const NOREPLY_EMAIL_SUFFIX = '@users.noreply.wisle.local';
const REFRESH_IDEMPOTENCY_GRACE_MS = 60_000;
const REFRESH_IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:-]{16,128}$/;

function constantTimeHexEqual(expectedHex: string, candidateHex: string): boolean {
  const expected = Buffer.from(expectedHex, 'utf8');
  const candidate = Buffer.from(candidateHex, 'utf8');
  if (expected.length !== candidate.length) {
    return false;
  }
  return timingSafeEqual(expected, candidate);
}

type ParsedRefreshIdempotencyKey =
  | { kind: 'absent' }
  | { kind: 'valid'; value: string }
  | { kind: 'invalid' };

function parseRefreshIdempotencyKey(raw?: string): ParsedRefreshIdempotencyKey {
  if (raw === undefined) return { kind: 'absent' };
  const trimmed = raw.trim();
  if (!trimmed) return { kind: 'absent' };
  if (!REFRESH_IDEMPOTENCY_KEY_RE.test(trimmed)) {
    return { kind: 'invalid' };
  }
  return { kind: 'valid', value: trimmed };
}

export const PASSWORD_PROVENANCE: AuthProvenance = Object.freeze({
  method: 'password',
  providerId: null,
  externalSubject: null,
  verifiedEmail: null,
});

export const RUNNER_PROVENANCE: AuthProvenance = Object.freeze({
  method: 'runner',
  providerId: null,
  externalSubject: null,
  verifiedEmail: null,
});

export function normalizeAuthProvenance(
  input?: Partial<AuthProvenance> | null,
): AuthProvenance {
  if (!input || (input.method !== 'external_oauth' && input.method !== 'runner')) {
    return PASSWORD_PROVENANCE;
  }
  if (input.method === 'runner') {
    return RUNNER_PROVENANCE;
  }
  const providerId =
    typeof input.providerId === 'string' && input.providerId.trim()
      ? input.providerId.trim().toLowerCase()
      : null;
  const externalSubject =
    typeof input.externalSubject === 'string' && input.externalSubject.trim()
      ? input.externalSubject.trim()
      : null;
  if (!providerId || !externalSubject) {
    return PASSWORD_PROVENANCE;
  }
  const rawEmail =
    typeof input.verifiedEmail === 'string' && input.verifiedEmail.trim()
      ? input.verifiedEmail.trim().toLowerCase()
      : null;
  const verifiedEmail =
    rawEmail && !rawEmail.endsWith(NOREPLY_EMAIL_SUFFIX) ? rawEmail : null;
  return {
    method: 'external_oauth',
    providerId,
    externalSubject,
    verifiedEmail,
  };
}

export function provenanceFromRow(row: {
  authMethod?: string | null;
  authProviderId?: string | null;
  authExternalSubject?: string | null;
  authVerifiedEmail?: string | null;
}): AuthProvenance {
  return normalizeAuthProvenance({
    method: (row.authMethod as AuthMethod | undefined) ?? 'password',
    providerId: row.authProviderId ?? null,
    externalSubject: row.authExternalSubject ?? null,
    verifiedEmail: row.authVerifiedEmail ?? null,
  });
}

export function isRunnerSessionId(sessionId: string | undefined | null): boolean {
  return typeof sessionId === 'string' && sessionId.startsWith('rses_');
}

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const ALLOWED_LOOPBACK_PATHS = new Set(['/auth/callback', '/callback', '/oauth/callback']);

/**
 * Normalize and validate OAuth2 redirect_uri against strict Wisle allowlist (no open redirect).
 * Rejects leading/trailing whitespace, '?' or '#' delimiters (including empty trailing '?'/'#'),
 * userinfo, and requires canonical origin + pathname strict equality.
 */
export function normalizeAllowedRedirectUri(raw: unknown, allowedOrigin?: string): string | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.trim() !== raw) {
    return null;
  }
  if (raw.includes('?') || raw.includes('#')) {
    return null;
  }
  if (raw === 'wisle://auth/callback') {
    return raw;
  }
  try {
    const parsed = new URL(raw);
    if (
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.search !== '' ||
      parsed.hash !== ''
    ) {
      return null;
    }
    if (
      parsed.protocol === 'http:' &&
      ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()) &&
      ALLOWED_LOOPBACK_PATHS.has(parsed.pathname)
    ) {
      const portNum = Number(parsed.port);
      if (parsed.port === '' || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return null;
      }
      const canonical = `${parsed.origin}${parsed.pathname}`;
      return raw === canonical ? canonical : null;
    }
    if (allowedOrigin) {
      try {
        const allowed = new URL(allowedOrigin);
        const expectedCanonical = `${allowed.origin}/login`;
        const canonical = `${parsed.origin}${parsed.pathname}`;
        if (
          (allowed.protocol === 'http:' || allowed.protocol === 'https:') &&
          parsed.origin === allowed.origin &&
          parsed.pathname === '/login' &&
          canonical === expectedCanonical &&
          raw === canonical
        ) {
          return canonical;
        }
      } catch {
        return null;
      }
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Validate OAuth2 redirect_uri against strict Wisle allowlist (no open redirect).
 */
export function isAllowedRedirectUri(raw: string, allowedOrigin?: string): boolean {
  return normalizeAllowedRedirectUri(raw, allowedOrigin) !== null;
}

const PKCE_CHALLENGE_RE = /^[A-Za-z0-9\-_]{43,128}$/;

export class AuthService {
  private readonly revokedListeners = new Set<(sessionId: string) => void>();
  private readonly inFlightIdempotentRefreshes = new Map<string, Promise<TokenPairResult>>();
  private readonly familyOpChains = new Map<string, Promise<void>>();
  private readonly rateLimiter: FixedWindowRateLimiter;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly githubExchanger?: GithubCodeExchanger,
    options?: { rateLimiter?: FixedWindowRateLimiter },
  ) {
    this.rateLimiter =
      options?.rateLimiter ??
      new FixedWindowRateLimiter({
        enabled: config.rateLimitEnabled,
        maxEntries: config.rateLimitMaxEntries,
      });
  }

  onSessionRevoked(listener: (sessionId: string) => void): () => void {
    this.revokedListeners.add(listener);
    return () => {
      this.revokedListeners.delete(listener);
    };
  }

  private notifySessionRevoked(sessionId: string): void {
    for (const listener of this.revokedListeners) {
      try {
        listener(sessionId);
      } catch {
        // Ignore listener error during revocation broadcast
      }
    }
  }

  isSessionActive(sessionId: string): boolean {
    const session = this.db
      .select()
      .from(authSessions)
      .where(eq(authSessions.id, sessionId))
      .get();
    return Boolean(session && session.revokedAtMs === null && session.expiresAtMs > Date.now());
  }

  getGithubOAuthClientId(): string | null {
    const direct = this.config.githubClientId?.trim();
    if (direct) return direct;
    const provider = this.config.externalOAuthProviders.find(
      (p) => p.kind === 'github' || p.id === 'github',
    );
    const providerClientId = provider?.clientId?.trim();
    return providerClientId || null;
  }

  assertFreshAuthEpoch(userId: string, tokenAuthEpoch?: number): number {
    const dbEpoch = this.identity.getUserAuthEpoch(userId);
    if (dbEpoch === null) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'User not found',
      });
    }
    if (
      typeof tokenAuthEpoch !== 'number' ||
      !Number.isInteger(tokenAuthEpoch) ||
      tokenAuthEpoch < dbEpoch
    ) {
      throw new AppError({
        code: 'AUTH_EPOCH_STALE',
        status: 401,
        message: 'Access token authEpoch is missing or stale; please refresh or re-authenticate',
        details: {
          currentAuthEpoch: dbEpoch,
          tokenAuthEpoch: tokenAuthEpoch ?? null,
        },
      });
    }
    return dbEpoch;
  }

  getServerInfo() {
    return {
      serverId: this.config.serverId,
      serverMode: this.config.serverMode,
      displayName: this.config.displayName,
      protocolVersion: this.config.protocolVersion,
      minClientVersion: this.config.minClientVersion,
      authMethods: this.config.authMethods,
      oauth: {
        authorizationEndpoint: this.config.oauthAuthorizePath,
        apiAuthorizationEndpoint: '/api/v1/auth/oauth/authorize',
        tokenEndpoint: '/api/v1/auth/oauth/token',
        codeChallengeMethodsSupported: ['S256'] as const,
        redirectUriAllowlist: [
          'wisle://auth/callback',
          'http://127.0.0.1:<port>/auth/callback',
          'http://127.0.0.1:<port>/callback',
          'http://127.0.0.1:<port>/oauth/callback',
          'http://localhost:<port>/auth/callback',
          'http://localhost:<port>/callback',
          'http://localhost:<port>/oauth/callback',
        ],
      },
      capabilities: {
        credentialsVault: true,
        deviceTunnel: true,
        mobileGateway: true,
        cloudSharing: this.config.cloudSharingEnabled === true,
        cloudSandbox: this.config.cloudSandboxEnabled,
        billing: this.config.billingEnabled,
        paidBilling: this.config.paidBillingEnabled,
        accountRemote: true,
        crossAccountRemote: true,
        githubApp: true,
        portableBundle: this.config.cloudSandboxEnabled,
        workspaceSync: this.config.cloudSandboxEnabled,
        emailVerification: false,
      },
      defaultModels: this.config.defaultModels,
    };
  }

  async changePassword(
    userId: string,
    input: { currentPassword?: string; newPassword: string },
    currentSessionId?: string,
  ): Promise<{ revokedOtherSessions: number }> {
    this.assertPasswordEnabled();
    const newPassword = input.newPassword ?? '';
    if (newPassword.length < 8 || newPassword.length > 256) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'New password must be between 8 and 256 characters',
      });
    }

    const user = this.identity.getUserById(userId);
    if (!user) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 404,
        message: 'User not found',
      });
    }

    if (user.passwordHash) {
      if (!input.currentPassword) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Current password is required',
        });
      }
      const rateLimitKey = `password_change:user:${userId}`;
      const consumed = this.rateLimiter.consume({
        key: rateLimitKey,
        limit: RATE_LIMIT_RULES.changePasswordUser.limit,
        windowMs: RATE_LIMIT_RULES.changePasswordUser.windowMs,
        scope: 'password_change',
      });
      if (!consumed.allowed) {
        throw createRateLimitError(consumed.retryAfterSec, consumed.scope);
      }
      try {
        const valid = await verifyPassword(input.currentPassword, user.passwordHash);
        if (!valid) {
          throw new AppError({
            code: 'AUTH_INVALID_CREDENTIALS',
            status: 401,
            message: 'Current password is incorrect',
          });
        }
        this.rateLimiter.reset(rateLimitKey);
      } catch (err) {
        if (!(err instanceof AppError && err.code === 'AUTH_INVALID_CREDENTIALS')) {
          this.rateLimiter.refundAll(consumed.reservations);
        }
        throw err;
      }
    }

    const nextHash = await hashPassword(newPassword);
    this.identity.updateUserPasswordHash(userId, nextHash);
    const revokedOtherSessions = await this.revokeOtherUserSessions(userId, currentSessionId);
    return { revokedOtherSessions };
  }

  listUserSessions(userId: string, currentSessionId?: string): ActiveUserSessionView[] {
    const now = Date.now();
    const keepFamilyId = currentSessionId
      ? (this.db
          .select({ familyId: authSessions.familyId })
          .from(authSessions)
          .where(and(eq(authSessions.id, currentSessionId), eq(authSessions.userId, userId)))
          .get()?.familyId ?? null)
      : null;

    const rows = this.db
      .select()
      .from(authSessions)
      .where(
        and(
          eq(authSessions.userId, userId),
          isNull(authSessions.revokedAtMs),
          gt(authSessions.expiresAtMs, now),
        ),
      )
      .orderBy(desc(authSessions.createdAtMs), desc(authSessions.id))
      .all();

    return rows
      .filter((row) => !isRunnerSessionId(row.id))
      .map((row) => ({
        id: row.id,
        isCurrent:
          row.id === currentSessionId ||
          (keepFamilyId !== null && row.familyId === keepFamilyId),
        createdAtMs: row.createdAtMs,
        expiresAtMs: row.expiresAtMs,
        authProvider: row.authProviderId || row.authMethod,
      }));
  }

  async revokeUserSession(
    userId: string,
    targetSessionId: string,
  ): Promise<{ revoked: boolean; sessionId: string }> {
    const cleanId = targetSessionId.trim();
    if (!cleanId || isRunnerSessionId(cleanId)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: 'Session not found',
      });
    }
    const row = this.db
      .select()
      .from(authSessions)
      .where(and(eq(authSessions.id, cleanId), eq(authSessions.userId, userId)))
      .get();
    if (!row || isRunnerSessionId(row.id)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: 'Session not found',
      });
    }
    await this.runWithFamilyLock(row.familyId, async () => {
      this.revokeSessionFamiliesSync([row.familyId], row.id);
    });
    return { revoked: true, sessionId: row.id };
  }

  async revokeOtherUserSessions(userId: string, keepSessionId?: string): Promise<number> {
    const keepRow = keepSessionId
      ? this.db
          .select({ familyId: authSessions.familyId })
          .from(authSessions)
          .where(and(eq(authSessions.id, keepSessionId), eq(authSessions.userId, userId)))
          .get()
      : undefined;
    const keepFamilyId = keepRow?.familyId ?? null;

    const candidateRows = this.db
      .select({
        id: authSessions.id,
        familyId: authSessions.familyId,
      })
      .from(authSessions)
      .where(and(eq(authSessions.userId, userId), isNull(authSessions.revokedAtMs)))
      .all()
      .filter(
        (row) =>
          !isRunnerSessionId(row.id) &&
          row.id !== keepSessionId &&
          (keepFamilyId === null || row.familyId !== keepFamilyId),
      );

    const familyIds = Array.from(new Set(candidateRows.map((row) => row.familyId))).sort();
    if (familyIds.length === 0) {
      if (this.identity.getUserById(userId)) {
        this.identity.incrementUserAuthEpoch(userId);
      }
      return 0;
    }

    let revokedCount = 0;
    const run = async (): Promise<void> => {
      const now = Date.now();
      const activeRows = this.db
        .select({ id: authSessions.id })
        .from(authSessions)
        .where(
          and(
            eq(authSessions.userId, userId),
            inArray(authSessions.familyId, familyIds),
            isNull(authSessions.revokedAtMs),
            gt(authSessions.expiresAtMs, now),
          ),
        )
        .all()
        .filter((row) => !isRunnerSessionId(row.id));
      revokedCount = activeRows.length;
      this.revokeSessionFamiliesSync(familyIds);
    };

    let wrapped = run;
    for (let i = familyIds.length - 1; i >= 0; i -= 1) {
      const fid = familyIds[i]!;
      const next = wrapped;
      wrapped = () => this.runWithFamilyLock(fid, next);
    }
    await wrapped();
    if (this.identity.getUserById(userId)) {
      this.identity.incrementUserAuthEpoch(userId);
    }
    return revokedCount;
  }

  private assertPasswordEnabled(): void {
    if (!this.config.authMethods.includes('password')) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Password authentication is disabled on this server',
      });
    }
  }

  async issueSessionTokensForUser(
    userId: string,
    spaceId?: string,
    authProvenance?: AuthProvenance,
  ): Promise<TokenPairResult> {
    const targetSpaceId = spaceId ?? this.identity.getPersonalSpace(userId)?.id;
    if (!targetSpaceId) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Personal space missing for user',
      });
    }
    return this.issueSessionTokens(userId, targetSpaceId, undefined, authProvenance);
  }

  private async issueSessionTokens(
    userId: string,
    spaceId: string,
    familyId?: string,
    authProvenance?: AuthProvenance,
  ): Promise<TokenPairResult> {
    const userRow = this.identity.getUserById(userId);
    const defaultSpace = this.identity.getPersonalSpace(userId);
    if (!userRow || !defaultSpace) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Account or personal space not found',
      });
    }

    const now = Date.now();
    const sessionId = `ses_${randomBytes(12).toString('hex')}`;
    const refreshToken = `rt_${randomBytes(32).toString('base64url')}`;
    const refreshTokenHash = sha256Hex(refreshToken);
    const provenance = normalizeAuthProvenance(authProvenance);

    this.db
      .insert(authSessions)
      .values({
        id: sessionId,
        userId,
        spaceId,
        familyId: familyId ?? `fam_${randomBytes(12).toString('hex')}`,
        refreshTokenHash,
        authMethod: provenance.method,
        authProviderId: provenance.providerId,
        authExternalSubject: provenance.externalSubject,
        authVerifiedEmail: provenance.verifiedEmail,
        expiresAtMs: now + this.config.refreshTokenTtlSec * 1000,
        revokedAtMs: null,
        createdAtMs: now,
      })
      .run();

    const accessToken = await signAccessJwt(
      { userId, sessionId, spaceId, authEpoch: userRow.authEpoch ?? 1 },
      {
        secret: this.config.jwtSecret,
        issuer: this.config.jwtIssuer,
        ttlSec: this.config.accessTokenTtlSec,
      },
    );
    const accountHubSpaceId = this.identity.resolveVerifiedAccountHubSpaceId(userId);
    const spacesList = this.identity.listUserSpaces(userId);

    return {
      tokenType: 'Bearer',
      accessToken,
      refreshToken,
      expiresInSec: this.config.accessTokenTtlSec,
      expiresAtMs: now + this.config.accessTokenTtlSec * 1000,
      accountHubSpaceId,
      user: toUserSummary(userRow),
      defaultSpace,
      spaces: spacesList,
    };
  }

  /**
   * Mint a revocable, non-refreshable Space-scoped access token for an isolated sandbox runner.
   */
  async mintRunnerAccessToken(input: {
    userId: string;
    spaceId: string;
    ttlSec?: number;
  }): Promise<{ token: string; sessionId: string; expiresAtMs: number }> {
    const ttlSec = input.ttlSec ?? 86_400;
    const now = Date.now();
    const expiresAtMs = now + ttlSec * 1000;
    const sessionId = `rses_${randomBytes(12).toString('hex')}`;
    const refreshTokenHash = sha256Hex(`runner_no_refresh_${randomBytes(32).toString('hex')}`);

    this.db
      .insert(authSessions)
      .values({
        id: sessionId,
        userId: input.userId,
        spaceId: input.spaceId,
        familyId: `rfam_${randomBytes(12).toString('hex')}`,
        refreshTokenHash,
        authMethod: RUNNER_PROVENANCE.method,
        authProviderId: RUNNER_PROVENANCE.providerId,
        authExternalSubject: RUNNER_PROVENANCE.externalSubject,
        authVerifiedEmail: RUNNER_PROVENANCE.verifiedEmail,
        expiresAtMs,
        revokedAtMs: null,
        createdAtMs: now,
      })
      .run();

    const authEpoch = this.identity.getUserAuthEpoch(input.userId) ?? 1;
    const token = await signAccessJwt(
      { userId: input.userId, sessionId, spaceId: input.spaceId, authEpoch },
      {
        secret: this.config.jwtSecret,
        issuer: this.config.jwtIssuer,
        ttlSec,
      },
    );

    return { token, sessionId, expiresAtMs };
  }

  private async runWithFamilyLock<T>(familyId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.familyOpChains.get(familyId) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const nextChain = prev.catch(() => {}).then(() => current);
    this.familyOpChains.set(familyId, nextChain);
    try {
      await prev.catch(() => {});
      return await fn();
    } finally {
      release();
      if (this.familyOpChains.get(familyId) === nextChain) {
        this.familyOpChains.delete(familyId);
      }
    }
  }

  /**
   * Check whether a runner session exists, is not revoked, matches owner & space,
   * and has more than `minRemainingMs` remaining according to AuthService's clock.
   */
  isRunnerSessionUsable(input: {
    sessionId: string;
    executionOwnerId: string;
    spaceId: string;
    minRemainingMs: number;
  }): boolean {
    if (!isRunnerSessionId(input.sessionId)) {
      return false;
    }
    const session = this.db
      .select()
      .from(authSessions)
      .where(eq(authSessions.id, input.sessionId))
      .get();
    if (!session || session.revokedAtMs !== null) {
      return false;
    }
    if (session.userId !== input.executionOwnerId || session.spaceId !== input.spaceId) {
      return false;
    }
    const minRemainingMs = Math.max(0, input.minRemainingMs);
    return session.expiresAtMs - Date.now() > minRemainingMs;
  }

  /**
   * Revoke an issued sandbox runner session immediately.
   */
  revokeRunnerSession(sessionId: string): void {
    const row = this.db
      .select({ familyId: authSessions.familyId })
      .from(authSessions)
      .where(eq(authSessions.id, sessionId))
      .get();
    this.revokeSessionFamiliesSync(row ? [row.familyId] : [], sessionId);
  }

  /**
   * Revoke all active sandbox runner (`rses_`) sessions for a space, optionally preserving one.
   * Never affects interactive user login sessions.
   */
  revokeSpaceRunnerSessions(spaceId: string, keepSessionId?: string): number {
    const now = Date.now();
    const revokedIds = this.db.transaction(
      (tx) => {
        const rows = tx
          .select({ id: authSessions.id })
          .from(authSessions)
          .where(and(eq(authSessions.spaceId, spaceId), isNull(authSessions.revokedAtMs)))
          .all()
          .filter((row) => isRunnerSessionId(row.id) && row.id !== keepSessionId);
        if (rows.length === 0) {
          return [] as string[];
        }
        const ids = rows.map((row) => row.id);
        tx.update(authSessions)
          .set({ revokedAtMs: now })
          .where(and(inArray(authSessions.id, ids), isNull(authSessions.revokedAtMs)))
          .run();
        return ids;
      },
      { behavior: 'immediate' },
    );
    for (const sessionId of revokedIds) {
      this.notifySessionRevoked(sessionId);
    }
    return revokedIds.length;
  }

  async registerWithPassword(
    input: {
      username: string;
      email: string;
      password: string;
      displayName?: string;
    },
    clientSource: ClientSource,
  ): Promise<TokenPairResult> {
    this.assertPasswordEnabled();
    const registerSpec: RateLimitCheckSpec =
      clientSource.kind === 'ip'
        ? {
            key: `register:src:${clientSource.key}`,
            limit: RATE_LIMIT_RULES.registerSource.limit,
            windowMs: RATE_LIMIT_RULES.registerSource.windowMs,
            scope: 'register',
          }
        : {
            key: 'register:global',
            limit: RATE_LIMIT_RULES.registerGlobalFallback.limit,
            windowMs: RATE_LIMIT_RULES.registerGlobalFallback.windowMs,
            scope: 'register',
          };
    const consumed = this.rateLimiter.consume(registerSpec);
    if (!consumed.allowed) {
      throw createRateLimitError(consumed.retryAfterSec, consumed.scope);
    }

    const normalizedEmail = input.email.trim().toLowerCase();
    if (this.config.adminEmails.includes(normalizedEmail)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'This email is reserved and cannot be registered via password signup',
      });
    }
    const passwordHash = await hashPassword(input.password);
    const { user, defaultSpace } = this.identity.createUserWithPersonalSpace({
      username: input.username,
      email: input.email,
      displayName: input.displayName ?? input.username,
      passwordHash,
      authProvider: 'password',
    });
    return this.issueSessionTokens(user.id, defaultSpace.id);
  }

  async authenticatePassword(
    usernameOrEmail: string,
    password: string,
    clientSource: ClientSource,
  ): Promise<{
    userId: string;
    spaceId: string;
  }> {
    this.assertPasswordEnabled();
    const accountHash = hashRateLimitAccount(usernameOrEmail);
    const accountKey =
      clientSource.kind === 'ip'
        ? `login:acct_src:${accountHash}:${clientSource.key}`
        : `login:acct:${accountHash}`;
    const specs: RateLimitCheckSpec[] =
      clientSource.kind === 'ip'
        ? [
            {
              key: accountKey,
              limit: RATE_LIMIT_RULES.loginAccountSource.limit,
              windowMs: RATE_LIMIT_RULES.loginAccountSource.windowMs,
              scope: 'login',
            },
            {
              key: `login:src:${clientSource.key}`,
              limit: RATE_LIMIT_RULES.loginSource.limit,
              windowMs: RATE_LIMIT_RULES.loginSource.windowMs,
              scope: 'login',
            },
          ]
        : [
            {
              key: accountKey,
              limit: RATE_LIMIT_RULES.loginAccountFallback.limit,
              windowMs: RATE_LIMIT_RULES.loginAccountFallback.windowMs,
              scope: 'login',
            },
          ];

    const consumed = this.rateLimiter.consumeAll(specs);
    if (!consumed.allowed) {
      throw createRateLimitError(consumed.retryAfterSec, consumed.scope);
    }

    try {
      const user = this.identity.getUserByLogin(usernameOrEmail);
      if (!user || !user.passwordHash) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Invalid username/email or password',
        });
      }
      const valid = await verifyPassword(password, user.passwordHash);
      if (!valid) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Invalid username/email or password',
        });
      }
      const space = this.identity.getPersonalSpace(user.id);
      if (!space) {
        throw new AppError({
          code: 'INTERNAL_ERROR',
          status: 500,
          message: 'Personal space missing for user',
        });
      }
      this.rateLimiter.reset(accountKey);
      if (consumed.reservations.length > 1) {
        this.rateLimiter.refund(consumed.reservations[1]!);
      }
      return { userId: user.id, spaceId: space.id };
    } catch (err) {
      if (!(err instanceof AppError && err.code === 'AUTH_INVALID_CREDENTIALS')) {
        this.rateLimiter.refundAll(consumed.reservations);
      }
      throw err;
    }
  }

  async loginWithPassword(
    input: {
      usernameOrEmail: string;
      password: string;
    },
    clientSource: ClientSource,
  ): Promise<TokenPairResult> {
    const { userId, spaceId } = await this.authenticatePassword(
      input.usernameOrEmail,
      input.password,
      clientSource,
    );
    return this.issueSessionTokens(userId, spaceId);
  }

  findRefreshSessionFamilyId(refreshToken: string): string | null {
    const hash = sha256Hex(refreshToken);
    const row = this.db
      .select({ familyId: authSessions.familyId })
      .from(authSessions)
      .where(eq(authSessions.refreshTokenHash, hash))
      .get();
    return row?.familyId ?? null;
  }

  issuePkceCode(input: {
    userId: string;
    spaceId: string;
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    scope?: string;
    state: string;
    allowedOrigin?: string;
    authProvenance?: AuthProvenance;
  }) {
    if (input.codeChallengeMethod !== 'S256' || !PKCE_CHALLENGE_RE.test(input.codeChallenge)) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Only S256 PKCE code_challenge_method with valid challenge is supported',
      });
    }
    const normalizedRedirectUri = normalizeAllowedRedirectUri(
      input.redirectUri,
      input.allowedOrigin,
    );
    if (!normalizedRedirectUri) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: `Disallowed redirectUri: ${input.redirectUri}`,
      });
    }

    const now = Date.now();
    const code = `ac_${randomBytes(24).toString('base64url')}`;
    const expiresAtMs = now + 300_000;
    const provenance = normalizeAuthProvenance(input.authProvenance);

    this.db
      .insert(authPkceCodes)
      .values({
        code,
        clientId: input.clientId,
        userId: input.userId,
        spaceId: input.spaceId,
        redirectUri: normalizedRedirectUri,
        codeChallenge: input.codeChallenge,
        codeChallengeMethod: 'S256',
        scope: input.scope ?? 'openid profile space:read space:write credentials:broker devices:tunnel',
        state: input.state,
        authMethod: provenance.method,
        authProviderId: provenance.providerId,
        authExternalSubject: provenance.externalSubject,
        authVerifiedEmail: provenance.verifiedEmail,
        expiresAtMs,
        consumedAtMs: null,
        createdAtMs: now,
      })
      .run();

    const redirectUrl = `${normalizedRedirectUri}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(input.state)}`;
    return { code, state: input.state, redirectUrl, expiresAtMs };
  }

  async exchangeAuthorizationCode(input: {
    code: string;
    clientId: string;
    redirectUri: string;
    codeVerifier: string;
    allowedOrigin?: string;
  }): Promise<TokenPairResult> {
    const row = this.db.select().from(authPkceCodes).where(eq(authPkceCodes.code, input.code)).get();
    const now = Date.now();
    if (!row || row.consumedAtMs !== null || row.expiresAtMs <= now) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Authorization code is missing, expired, or already consumed',
      });
    }
    const normalizedRedirectUri = normalizeAllowedRedirectUri(
      input.redirectUri,
      input.allowedOrigin,
    );
    if (
      !normalizedRedirectUri ||
      row.clientId !== input.clientId ||
      row.redirectUri !== normalizedRedirectUri
    ) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'clientId or redirectUri mismatch',
      });
    }
    if (!verifyPkceS256(input.codeVerifier, row.codeChallenge)) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 401,
        message: 'PKCE code_verifier check failed',
      });
    }

    // Atomic single-use consumption guard prevents concurrent replay.
    const claimed = this.db
      .update(authPkceCodes)
      .set({ consumedAtMs: now })
      .where(and(eq(authPkceCodes.code, input.code), isNull(authPkceCodes.consumedAtMs)))
      .run();

    if (claimed.changes !== 1) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Authorization code already consumed',
      });
    }

    return this.issueSessionTokens(row.userId, row.spaceId, undefined, provenanceFromRow(row));
  }

  private resolveIdempotentRotation(
    session: typeof authSessions.$inferSelect,
    idempotencyKey: string | null,
    now: number,
  ): TokenPairResult | null {
    if (!idempotencyKey) {
      return null;
    }
    const rot = this.db
      .select()
      .from(authRefreshRotations)
      .where(eq(authRefreshRotations.oldSessionId, session.id))
      .get();
    if (!rot || rot.expiresAtMs <= now) {
      return null;
    }
    if (!constantTimeHexEqual(rot.idempotencyKeyHash, sha256Hex(idempotencyKey))) {
      return null;
    }
    const child = this.db
      .select()
      .from(authSessions)
      .where(eq(authSessions.id, rot.newSessionId))
      .get();
    if (!child || child.revokedAtMs !== null || child.expiresAtMs <= now) {
      return null;
    }
    let pair: { accessToken: string; refreshToken: string };
    try {
      const blob = JSON.parse(rot.encryptedResultJson) as EncryptedBlob;
      pair = decryptCredentialPayload<{ accessToken: string; refreshToken: string }>(
        this.config.credentialsMasterKey,
        blob,
        {
          credentialId: session.id,
          scope: 'auth_refresh_rotation',
          ownerUserId: session.userId,
          spaceId: session.spaceId,
        },
      );
    } catch {
      return null;
    }
    const userRow = this.identity.getUserById(session.userId);
    const defaultSpace = this.identity.getPersonalSpace(session.userId);
    if (!userRow || !defaultSpace) {
      return null;
    }
    const accountHubSpaceId = this.identity.resolveVerifiedAccountHubSpaceId(session.userId);
    const spacesList = this.identity.listUserSpaces(session.userId);
    return {
      tokenType: 'Bearer',
      accessToken: pair.accessToken,
      refreshToken: pair.refreshToken,
      expiresInSec: this.config.accessTokenTtlSec,
      expiresAtMs: rot.createdAtMs + this.config.accessTokenTtlSec * 1000,
      accountHubSpaceId,
      user: toUserSummary(userRow),
      defaultSpace,
      spaces: spacesList,
    };
  }

  private revokeFamilyOnReplay(familyId: string, now: number): never {
    const familyRows = this.db
      .select({ id: authSessions.id })
      .from(authSessions)
      .where(eq(authSessions.familyId, familyId))
      .all();
    this.db
      .delete(authRefreshRotations)
      .where(eq(authRefreshRotations.familyId, familyId))
      .run();
    this.db
      .update(authSessions)
      .set({ revokedAtMs: now })
      .where(eq(authSessions.familyId, familyId))
      .run();
    for (const famRow of familyRows) {
      this.notifySessionRevoked(famRow.id);
    }
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 401,
      message: 'Refresh token replay detected; session family revoked',
    });
  }

  async refreshTokens(
    refreshToken: string,
    opts?: { idempotencyKey?: string },
  ): Promise<TokenPairResult> {
    const parsedKey = parseRefreshIdempotencyKey(opts?.idempotencyKey);
    const hash = sha256Hex(refreshToken);
    if (parsedKey.kind === 'valid') {
      const coalesceKey = `${hash}:${parsedKey.value}`;
      const existing = this.inFlightIdempotentRefreshes.get(coalesceKey);
      if (existing) {
        return existing;
      }
      const p = this.executeRefreshTokens(hash, parsedKey).finally(() => {
        if (this.inFlightIdempotentRefreshes.get(coalesceKey) === p) {
          this.inFlightIdempotentRefreshes.delete(coalesceKey);
        }
      });
      this.inFlightIdempotentRefreshes.set(coalesceKey, p);
      return p;
    }
    return this.executeRefreshTokens(hash, parsedKey);
  }

  private async executeRefreshTokens(
    refreshTokenHash: string,
    parsedKey: ParsedRefreshIdempotencyKey,
  ): Promise<TokenPairResult> {
    const initialSession = this.db
      .select()
      .from(authSessions)
      .where(eq(authSessions.refreshTokenHash, refreshTokenHash))
      .get();

    if (!initialSession) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Invalid refresh token',
      });
    }

    return this.runWithFamilyLock(initialSession.familyId, async () => {
      const session = this.db
        .select()
        .from(authSessions)
        .where(eq(authSessions.id, initialSession.id))
        .get();

      const now = Date.now();
      if (!session) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Invalid refresh token',
        });
      }

      if (session.revokedAtMs !== null) {
        if (parsedKey.kind === 'valid') {
          const idempotentResult = this.resolveIdempotentRotation(session, parsedKey.value, now);
          if (idempotentResult) {
            return idempotentResult;
          }
        }
        // Any replay against an already-rotated/revoked token (missing key, invalid key format, expired, or wrong key) revokes the entire session family.
        this.revokeFamilyOnReplay(session.familyId, now);
      }

      if (session.expiresAtMs <= now) {
        throw new AppError({
          code: 'AUTH_TOKEN_EXPIRED',
          status: 401,
          message: 'Refresh token expired',
          retryable: false,
        });
      }

      if (parsedKey.kind === 'invalid') {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Invalid refresh Idempotency-Key format',
        });
      }
      const idempotencyKey = parsedKey.kind === 'valid' ? parsedKey.value : null;

      const userRow = this.identity.getUserById(session.userId);
      const defaultSpace = this.identity.getPersonalSpace(session.userId);
      if (!userRow || !defaultSpace) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Account or personal space not found',
        });
      }

      const provenance = provenanceFromRow(session);
      const newSessionId = `ses_${randomBytes(12).toString('hex')}`;
      const newRefreshToken = `rt_${randomBytes(32).toString('base64url')}`;
      const newRefreshTokenHash = sha256Hex(newRefreshToken);
      const newAccessToken = await signAccessJwt(
        {
          userId: session.userId,
          sessionId: newSessionId,
          spaceId: session.spaceId,
          authEpoch: userRow.authEpoch ?? 1,
        },
        {
          secret: this.config.jwtSecret,
          issuer: this.config.jwtIssuer,
          ttlSec: this.config.accessTokenTtlSec,
        },
      );

      const encryptedResultJson = idempotencyKey
        ? JSON.stringify(
            encryptCredentialPayload(
              this.config.credentialsMasterKey,
              { accessToken: newAccessToken, refreshToken: newRefreshToken },
              {
                credentialId: session.id,
                scope: 'auth_refresh_rotation',
                ownerUserId: session.userId,
                spaceId: session.spaceId,
              },
            ),
          )
        : null;

      const txNow = Date.now();
      const txRes = this.db.transaction(
        (tx) => {
          const fresh = tx
            .select()
            .from(authSessions)
            .where(eq(authSessions.id, session.id))
            .get();
          if (!fresh || fresh.revokedAtMs !== null) {
            return { outcome: 'already_revoked' as const };
          }
          if (fresh.expiresAtMs <= txNow) {
            return { outcome: 'expired' as const };
          }

          const revoked = tx
            .update(authSessions)
            .set({ revokedAtMs: txNow })
            .where(and(eq(authSessions.id, session.id), isNull(authSessions.revokedAtMs)))
            .run();
          if (revoked.changes !== 1) {
            return { outcome: 'already_revoked' as const };
          }

          tx.insert(authSessions)
            .values({
              id: newSessionId,
              userId: session.userId,
              spaceId: session.spaceId,
              familyId: session.familyId,
              refreshTokenHash: newRefreshTokenHash,
              authMethod: provenance.method,
              authProviderId: provenance.providerId,
              authExternalSubject: provenance.externalSubject,
              authVerifiedEmail: provenance.verifiedEmail,
              expiresAtMs: txNow + this.config.refreshTokenTtlSec * 1000,
              revokedAtMs: null,
              createdAtMs: txNow,
            })
            .run();

          if (idempotencyKey && encryptedResultJson) {
            tx.insert(authRefreshRotations)
              .values({
                oldSessionId: session.id,
                familyId: session.familyId,
                idempotencyKeyHash: sha256Hex(idempotencyKey),
                newSessionId,
                encryptedResultJson,
                expiresAtMs: txNow + REFRESH_IDEMPOTENCY_GRACE_MS,
                createdAtMs: txNow,
              })
              .run();
          }

          tx.delete(authRefreshRotations)
            .where(lte(authRefreshRotations.expiresAtMs, txNow))
            .run();

          return { outcome: 'rotated' as const };
        },
        { behavior: 'immediate' },
      );

      if (txRes.outcome === 'expired') {
        throw new AppError({
          code: 'AUTH_TOKEN_EXPIRED',
          status: 401,
          message: 'Refresh token expired',
          retryable: false,
        });
      }
      if (txRes.outcome === 'already_revoked') {
        if (idempotencyKey) {
          const idempotentResult = this.resolveIdempotentRotation(session, idempotencyKey, txNow);
          if (idempotentResult) {
            return idempotentResult;
          }
        }
        this.revokeFamilyOnReplay(session.familyId, txNow);
      }

      const accountHubSpaceId = this.identity.resolveVerifiedAccountHubSpaceId(session.userId);
      const spacesList = this.identity.listUserSpaces(session.userId);
      return {
        tokenType: 'Bearer',
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
        expiresInSec: this.config.accessTokenTtlSec,
        expiresAtMs: txNow + this.config.accessTokenTtlSec * 1000,
        accountHubSpaceId,
        user: toUserSummary(userRow),
        defaultSpace,
        spaces: spacesList,
      };
    });
  }

  async loginWithGithubCallback(input: {
    githubCode: string;
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    state: string;
  }) {
    if (!this.config.authMethods.includes('github')) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'GitHub OAuth is disabled on this server',
      });
    }
    if (!this.githubExchanger) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 501,
        message: 'GitHub OAuth upstream exchanger is not configured',
      });
    }
    const profile = await this.githubExchanger(input.githubCode);
    let user = this.identity.getUserByExternal('github', profile.id);
    let spaceId: string;
    if (!user) {
      const created = this.identity.createUserWithPersonalSpace({
        username: `gh_${profile.login}`,
        email: profile.email,
        displayName: profile.name ?? profile.login,
        passwordHash: null,
        authProvider: 'github',
        externalSubject: profile.id,
      });
      user = created.user;
      spaceId = created.defaultSpace.id;
    } else {
      spaceId = this.identity.getPersonalSpace(user.id)!.id;
    }

    const cleanEmail = profile.email?.trim().toLowerCase() || null;
    const verifiedEmail =
      profile.emailVerified === true &&
      cleanEmail &&
      !cleanEmail.endsWith(NOREPLY_EMAIL_SUFFIX)
        ? cleanEmail
        : null;

    return this.issuePkceCode({
      userId: user.id,
      spaceId,
      clientId: input.clientId,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      codeChallengeMethod: input.codeChallengeMethod,
      state: input.state,
      authProvenance: {
        method: 'external_oauth',
        providerId: 'github',
        externalSubject: profile.id,
        verifiedEmail,
      },
    });
  }

  private revokeSessionFamiliesSync(
    familyIds: readonly string[],
    fallbackSessionId?: string,
  ): void {
    const uniqueFamilies = Array.from(new Set(familyIds.filter(Boolean)));
    const now = Date.now();
    const affectedIds = this.db.transaction(
      (tx) => {
        const idSet = new Set<string>();
        if (fallbackSessionId) {
          idSet.add(fallbackSessionId);
        }
        if (uniqueFamilies.length > 0) {
          const rows = tx
            .select({ id: authSessions.id })
            .from(authSessions)
            .where(inArray(authSessions.familyId, uniqueFamilies))
            .all();
          for (const row of rows) {
            idSet.add(row.id);
          }
        }
        const allIds = [...idSet];
        const revokeConds = [];
        if (uniqueFamilies.length > 0) {
          revokeConds.push(inArray(authSessions.familyId, uniqueFamilies));
        }
        if (fallbackSessionId) {
          revokeConds.push(eq(authSessions.id, fallbackSessionId));
        }
        if (revokeConds.length > 0) {
          tx.update(authSessions)
            .set({ revokedAtMs: now })
            .where(and(or(...revokeConds), isNull(authSessions.revokedAtMs)))
            .run();
        }
        const rotConds = [];
        if (uniqueFamilies.length > 0) {
          rotConds.push(inArray(authRefreshRotations.familyId, uniqueFamilies));
        }
        if (allIds.length > 0) {
          rotConds.push(inArray(authRefreshRotations.oldSessionId, allIds));
          rotConds.push(inArray(authRefreshRotations.newSessionId, allIds));
        }
        if (rotConds.length > 0) {
          tx.delete(authRefreshRotations).where(or(...rotConds)).run();
        }
        return allIds;
      },
      { behavior: 'immediate' },
    );
    for (const id of affectedIds) {
      this.notifySessionRevoked(id);
    }
  }

  async verifyLogoutBearerToken(token: string): Promise<{
    actorUserId: string;
    sessionId: string;
    familyId: string;
  }> {
    try {
      const claims = await verifyAccessJwt(token, {
        secret: this.config.jwtSecret,
        issuer: this.config.jwtIssuer,
      });
      const sessionKind: SessionKind = isRunnerSessionId(claims.sid) ? 'runner' : 'user';
      if (sessionKind === 'runner') {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Runner control tokens are restricted to runner endpoints',
          details: { reason: 'runner_session_forbidden' },
        });
      }
      const now = Date.now();
      const session = this.db
        .select()
        .from(authSessions)
        .where(eq(authSessions.id, claims.sid))
        .get();
      if (!session || session.expiresAtMs <= now) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Session has been revoked or logged out',
          details: { reason: 'session_revoked' },
        });
      }
      if (session.revokedAtMs !== null) {
        // Allow pre-rotation access token from the same session family to revoke the active child session on logout.
        const activeFamilyMember = this.db
          .select({ id: authSessions.id })
          .from(authSessions)
          .where(
            and(
              eq(authSessions.familyId, session.familyId),
              isNull(authSessions.revokedAtMs),
              gt(authSessions.expiresAtMs, now),
            ),
          )
          .get();
        if (!activeFamilyMember) {
          throw new AppError({
            code: 'AUTH_INVALID_CREDENTIALS',
            status: 401,
            message: 'Session has been revoked or logged out',
            details: { reason: 'session_revoked' },
          });
        }
      }
      return {
        actorUserId: claims.sub,
        sessionId: session.id,
        familyId: session.familyId,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      const joseCode = (err as { code?: unknown })?.code;
      if (joseCode === 'ERR_JWT_EXPIRED') {
        throw new AppError({
          code: 'AUTH_TOKEN_EXPIRED',
          status: 401,
          message: 'Access token expired',
          retryable: true,
          details: { reason: 'token_expired' },
        });
      }
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Invalid access token',
        details: { reason: 'invalid_token' },
      });
    }
  }

  verifyLogoutRefreshToken(refreshToken: string): {
    actorUserId: string;
    sessionId: string;
    familyId: string;
  } {
    const hash = sha256Hex(refreshToken);
    const now = Date.now();
    const session = this.db
      .select()
      .from(authSessions)
      .where(eq(authSessions.refreshTokenHash, hash))
      .get();
    if (!session || isRunnerSessionId(session.id) || session.expiresAtMs <= now) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Session has been revoked or logged out',
        details: { reason: 'session_revoked' },
      });
    }
    if (session.revokedAtMs !== null) {
      const activeFamilyMember = this.db
        .select({ id: authSessions.id })
        .from(authSessions)
        .where(
          and(
            eq(authSessions.familyId, session.familyId),
            isNull(authSessions.revokedAtMs),
            gt(authSessions.expiresAtMs, now),
          ),
        )
        .get();
      if (!activeFamilyMember) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Session has been revoked or logged out',
          details: { reason: 'session_revoked' },
        });
      }
    }
    return {
      actorUserId: session.userId,
      sessionId: session.id,
      familyId: session.familyId,
    };
  }

  async logout(
    sessionId: string,
    refreshToken?: string,
    expectedUserId?: string,
  ): Promise<void> {
    const familyIdSet = new Set<string>();
    const accessRow = this.db
      .select({ familyId: authSessions.familyId, userId: authSessions.userId })
      .from(authSessions)
      .where(eq(authSessions.id, sessionId))
      .get();
    if (accessRow) {
      familyIdSet.add(accessRow.familyId);
    }
    const ownerUserId = expectedUserId ?? accessRow?.userId ?? null;
    if (refreshToken) {
      const hash = sha256Hex(refreshToken);
      const refreshRow = this.db
        .select({ familyId: authSessions.familyId, userId: authSessions.userId })
        .from(authSessions)
        .where(eq(authSessions.refreshTokenHash, hash))
        .get();
      if (refreshRow && (!ownerUserId || refreshRow.userId === ownerUserId)) {
        familyIdSet.add(refreshRow.familyId);
      }
    }
    const familyIds = [...familyIdSet].sort();
    const run = async (): Promise<void> => {
      this.revokeSessionFamiliesSync(familyIds, sessionId);
    };
    let wrapped = run;
    for (let i = familyIds.length - 1; i >= 0; i -= 1) {
      const fid = familyIds[i]!;
      const next = wrapped;
      wrapped = () => this.runWithFamilyLock(fid, next);
    }
    await wrapped();
  }

  pruneExpiredRecords(nowMs: number = Date.now()): AuthGcResult {
    const revokedCutoffMs = nowMs - REFRESH_IDEMPOTENCY_GRACE_MS;
    return this.db.transaction(
      (tx) => {
        const extStates = tx
          .delete(externalOAuthStates)
          .where(lte(externalOAuthStates.expiresAtMs, nowMs))
          .run().changes;
        const mcpStates = tx
          .delete(mcpOAuthStates)
          .where(lte(mcpOAuthStates.expiresAtMs, nowMs))
          .run().changes;
        const pkceCodes = tx
          .delete(authPkceCodes)
          .where(lte(authPkceCodes.expiresAtMs, nowMs))
          .run().changes;
        const idpCodes = tx
          .delete(oidcIdpCodes)
          .where(lte(oidcIdpCodes.expiresAtMs, nowMs))
          .run().changes;
        const refreshRotations = tx
          .delete(authRefreshRotations)
          .where(lte(authRefreshRotations.expiresAtMs, nowMs))
          .run().changes;

        // Preserve revoked parent sessions belonging to families that still have an active session
        // so refresh-token replay detection continues to revoke live families.
        const activeFamilyRows = tx
          .select({ familyId: authSessions.familyId })
          .from(authSessions)
          .where(and(isNull(authSessions.revokedAtMs), gt(authSessions.expiresAtMs, nowMs)))
          .all();
        const activeFamilyIds = Array.from(new Set(activeFamilyRows.map((row) => row.familyId)));

        const expiredSessions = tx
          .delete(authSessions)
          .where(lte(authSessions.expiresAtMs, nowMs))
          .run().changes;

        const deadRevokedCondition =
          activeFamilyIds.length > 0
            ? and(
                isNotNull(authSessions.revokedAtMs),
                lte(authSessions.revokedAtMs, revokedCutoffMs),
                notInArray(authSessions.familyId, activeFamilyIds),
              )
            : and(
                isNotNull(authSessions.revokedAtMs),
                lte(authSessions.revokedAtMs, revokedCutoffMs),
              );
        const deadRevokedSessions = tx
          .delete(authSessions)
          .where(deadRevokedCondition)
          .run().changes;

        const sessionsDeleted = expiredSessions + deadRevokedSessions;
        const total =
          extStates + mcpStates + pkceCodes + idpCodes + refreshRotations + sessionsDeleted;

        return {
          externalOAuthStates: extStates,
          mcpOAuthStates: mcpStates,
          pkceCodes,
          oidcIdpCodes: idpCodes,
          refreshRotations,
          authSessions: sessionsDeleted,
          total,
        };
      },
      { behavior: 'immediate' },
    );
  }

  async verifyBearerToken(
    token: string,
    opts?: { allowRunner?: boolean; requireRunnerOnly?: boolean },
  ): Promise<{
    actorUserId: string;
    sessionId: string;
    activeSpaceId: string;
    sessionKind: SessionKind;
    authProvenance: AuthProvenance;
    authEpoch?: number;
  }> {
    if (isDataPlaneJwt(token)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Scoped data-plane tokens cannot be used as control-plane Bearer tokens',
      });
    }
    try {
      const claims = await verifyAccessJwt(token, {
        secret: this.config.jwtSecret,
        issuer: this.config.jwtIssuer,
      });
      const session = this.db
        .select()
        .from(authSessions)
        .where(eq(authSessions.id, claims.sid))
        .get();
      if (!session || session.revokedAtMs !== null || session.expiresAtMs <= Date.now()) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Session has been revoked or logged out',
          details: { reason: 'session_revoked' },
        });
      }
      const sessionKind: SessionKind = isRunnerSessionId(claims.sid) ? 'runner' : 'user';
      if (opts?.requireRunnerOnly === true) {
        if (sessionKind !== 'runner') {
          throw new AppError({
            code: 'AUTH_FORBIDDEN',
            status: 403,
            message: 'Runner control token is required for this endpoint',
            details: { reason: 'runner_session_required' },
          });
        }
      } else if (sessionKind === 'runner' && opts?.allowRunner !== true) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Runner control tokens are restricted to runner endpoints',
          details: { reason: 'runner_session_forbidden' },
        });
      }
      const authProvenance =
        sessionKind === 'runner' ? RUNNER_PROVENANCE : provenanceFromRow(session);
      return {
        actorUserId: claims.sub,
        sessionId: claims.sid,
        activeSpaceId: claims.spaceId,
        sessionKind,
        authProvenance,
        ...(claims.ae !== undefined ? { authEpoch: claims.ae } : {}),
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      const joseCode = (err as { code?: unknown })?.code;
      if (joseCode === 'ERR_JWT_EXPIRED') {
        throw new AppError({
          code: 'AUTH_TOKEN_EXPIRED',
          status: 401,
          message: 'Access token expired',
          retryable: true,
          details: { reason: 'token_expired' },
        });
      }
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Invalid access token',
        details: { reason: 'invalid_token' },
      });
    }
  }
}
