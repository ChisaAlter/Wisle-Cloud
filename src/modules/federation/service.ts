import { randomBytes, timingSafeEqual } from 'node:crypto';
import { and, asc, desc, eq, gt, isNull } from 'drizzle-orm';
import {
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type CryptoKey,
  type JWK,
} from 'jose';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  oidcIdpCodes,
  oidcIdpKeys,
  userLinkedServers,
  users,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { AuthMethod, AuthProvenance } from '../../shared/http.js';
import { sha256Hex, verifyPkceS256 } from '../auth/crypto.js';
import { normalizeAuthProvenance, provenanceFromRow } from '../auth/service.js';
import type { IdentityService } from '../identity/service.js';
import { newId } from '../identity/service.js';
import {
  decryptCredentialPayload,
  encryptCredentialPayload,
  type EncryptedBlob,
} from '../credentials/crypto.js';

const MAX_LINKED_SERVERS_PER_USER = 20;
const OIDC_CODE_TTL_MS = 120_000;
const OIDC_TOKEN_TTL_SEC = 300;
const OIDC_PROVIDER_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9\-_]{43,128}$/;
const NOREPLY_EMAIL_SUFFIX = '@users.noreply.wisle.local';
const OIDC_USERINFO_AUDIENCE = 'oidc:userinfo';

export interface LinkedServerView {
  id: string;
  name: string;
  serverOrigin: string;
  serverId: string | null;
  oidcProviderId: string;
  oidcClientId: string;
  redirectUri: string;
  allowAnyWisleUser: boolean;
  createdAtMs: number;
  updatedAtMs: number;
  lastUsedAtMs: number | null;
}

export interface LinkedServerWithSecretResult {
  server: LinkedServerView;
  oidcClientSecret: string;
  oidcIssuer: string;
  oidcEnvSnippet: string;
}

export interface ValidatedOidcAuthorizeRequest {
  server: LinkedServerView;
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface OidcClaimsPayload {
  sub: string;
  preferred_username: string;
  name: string;
  picture?: string;
  email_verified: boolean;
  email?: string;
  wisle_auth_method: 'password' | 'external_oauth';
  wisle_auth_provider?: string;
  wisle_admin_verified_email?: string;
}

interface LoadedSigningKey {
  kid: string;
  publicJwk: JWK;
  privateKey: CryptoKey;
}

export function normalizeLinkedServerOrigin(rawOrigin: unknown): string {
  if (typeof rawOrigin !== 'string' || !rawOrigin || rawOrigin.trim() !== rawOrigin) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'serverOrigin must be a canonical http or https origin without surrounding whitespace',
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid serverOrigin URL',
    });
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'serverOrigin must use http or https protocol',
    });
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'serverOrigin must not contain credentials',
    });
  }
  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'serverOrigin must be a pure origin without path, query, or fragment',
    });
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || host === '0.0.0.0' || host === '::' || host === '[::]') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'serverOrigin hostname cannot be an unspecified bind address',
    });
  }
  return parsed.origin;
}

function toLinkedServerView(row: typeof userLinkedServers.$inferSelect): LinkedServerView {
  return {
    id: row.id,
    name: row.name,
    serverOrigin: row.serverOrigin,
    serverId: row.serverId ?? null,
    oidcProviderId: row.oidcProviderId,
    oidcClientId: row.oidcClientId,
    redirectUri: row.redirectUri,
    allowAnyWisleUser: Boolean(row.allowAnyWisleUser),
    createdAtMs: row.createdAtMs,
    updatedAtMs: row.updatedAtMs,
    lastUsedAtMs: row.lastUsedAtMs ?? null,
  };
}

function formatOidcEnvSnippet(input: {
  displayName: string;
  oidcProviderId: string;
  oidcIssuer: string;
  oidcClientId: string;
  oidcClientSecret: string;
}): string {
  return [
    'WISLE_AUTH_METHODS=password,pkce,oidc',
    `OIDC_PROVIDER_ID=${input.oidcProviderId}`,
    `OIDC_DISPLAY_NAME=${input.displayName}`,
    `OIDC_ISSUER=${input.oidcIssuer}`,
    `OIDC_CLIENT_ID=${input.oidcClientId}`,
    `OIDC_CLIENT_SECRET=${input.oidcClientSecret}`,
  ].join('\n');
}

function constantTimeHexEqual(expectedHex: string, candidateHex: string): boolean {
  const expected = Buffer.from(expectedHex, 'utf8');
  const candidate = Buffer.from(candidateHex, 'utf8');
  if (expected.length !== candidate.length) {
    return false;
  }
  return timingSafeEqual(expected, candidate);
}

export class FederationService {
  private cachedSigningKey: Promise<LoadedSigningKey> | null = null;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    deps: { now?: () => number } = {},
  ) {
    this.now = deps.now ?? Date.now;
  }

  private readonly now: () => number;

  assertIdpEnabled(): void {
    if (!this.config.oidcIdpEnabled) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 404,
        message: 'OIDC Identity Provider is disabled on this server',
      });
    }
  }

  listLinkedServers(ownerUserId: string): LinkedServerView[] {
    const rows = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.ownerUserId, ownerUserId))
      .orderBy(asc(userLinkedServers.createdAtMs), asc(userLinkedServers.id))
      .all();
    return rows.map(toLinkedServerView);
  }

  createLinkedServer(
    ownerUserId: string,
    input: {
      name: string;
      serverOrigin: string;
      serverId?: string | null;
      oidcProviderId?: string;
      allowAnyWisleUser?: boolean;
    },
    oidcIssuer: string,
  ): LinkedServerWithSecretResult {
    this.assertIdpEnabled();

    const cleanName = input.name.trim();
    if (!cleanName || cleanName.length > 80) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Linked server name must be between 1 and 80 characters',
      });
    }

    const normalizedOrigin = normalizeLinkedServerOrigin(input.serverOrigin);
    const providerId = (input.oidcProviderId ?? 'wisle').trim();
    if (!OIDC_PROVIDER_ID_RE.test(providerId)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid oidcProviderId format',
      });
    }
    const cleanServerId = input.serverId?.trim() || null;
    if (cleanServerId && cleanServerId.length > 128) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'serverId must be at most 128 characters',
      });
    }

    const existingForOwner = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.ownerUserId, ownerUserId))
      .all();
    if (existingForOwner.length >= MAX_LINKED_SERVERS_PER_USER) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Linked server limit (${MAX_LINKED_SERVERS_PER_USER}) reached`,
      });
    }
    if (existingForOwner.some((row) => row.serverOrigin === normalizedOrigin)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 409,
        message: `Server origin '${normalizedOrigin}' is already linked to this account`,
      });
    }

    const now = this.now();
    const id = newId('lsrv');
    const oidcClientId = `woc_${randomBytes(16).toString('hex')}`;
    const oidcClientSecret = `wos_${randomBytes(24).toString('base64url')}`;
    const secretHash = sha256Hex(oidcClientSecret);
    const redirectUri = `${normalizedOrigin}/api/v1/auth/external/${encodeURIComponent(providerId)}/callback`;

    this.db
      .insert(userLinkedServers)
      .values({
        id,
        ownerUserId,
        name: cleanName,
        serverOrigin: normalizedOrigin,
        serverId: cleanServerId,
        oidcProviderId: providerId,
        oidcClientId,
        oidcClientSecretHash: secretHash,
        redirectUri,
        allowAnyWisleUser: Boolean(input.allowAnyWisleUser),
        createdAtMs: now,
        updatedAtMs: now,
        lastUsedAtMs: null,
      })
      .run();

    const created = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.id, id))
      .get();
    if (!created) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: 'Failed to load newly created linked server',
      });
    }

    const view = toLinkedServerView(created);
    return {
      server: view,
      oidcClientSecret,
      oidcIssuer,
      oidcEnvSnippet: formatOidcEnvSnippet({
        displayName: this.config.displayName,
        oidcProviderId: providerId,
        oidcIssuer,
        oidcClientId,
        oidcClientSecret,
      }),
    };
  }

  updateLinkedServer(
    ownerUserId: string,
    linkedServerId: string,
    input: {
      name?: string;
      serverId?: string | null;
      allowAnyWisleUser?: boolean;
    },
  ): LinkedServerView {
    this.assertIdpEnabled();

    const existing = this.getOwnedLinkedServerOrThrow(ownerUserId, linkedServerId);
    const nextName = input.name !== undefined ? input.name.trim() : existing.name;
    if (!nextName || nextName.length > 80) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Linked server name must be between 1 and 80 characters',
      });
    }
    const nextServerId =
      input.serverId === undefined ? existing.serverId : (input.serverId?.trim() || null);
    if (nextServerId && nextServerId.length > 128) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'serverId must be at most 128 characters',
      });
    }
    const nextAllowAny =
      input.allowAnyWisleUser !== undefined
        ? Boolean(input.allowAnyWisleUser)
        : Boolean(existing.allowAnyWisleUser);

    const now = this.now();
    this.db
      .update(userLinkedServers)
      .set({
        name: nextName,
        serverId: nextServerId,
        allowAnyWisleUser: nextAllowAny,
        updatedAtMs: now,
      })
      .where(and(eq(userLinkedServers.id, existing.id), eq(userLinkedServers.ownerUserId, ownerUserId)))
      .run();

    const updated = this.getOwnedLinkedServerOrThrow(ownerUserId, linkedServerId);
    return toLinkedServerView(updated);
  }

  rotateLinkedServerSecret(
    ownerUserId: string,
    linkedServerId: string,
    oidcIssuer: string,
  ): LinkedServerWithSecretResult {
    this.assertIdpEnabled();

    const existing = this.getOwnedLinkedServerOrThrow(ownerUserId, linkedServerId);
    const oidcClientSecret = `wos_${randomBytes(24).toString('base64url')}`;
    const secretHash = sha256Hex(oidcClientSecret);
    const now = this.now();

    this.db
      .update(userLinkedServers)
      .set({
        oidcClientSecretHash: secretHash,
        updatedAtMs: now,
      })
      .where(and(eq(userLinkedServers.id, existing.id), eq(userLinkedServers.ownerUserId, ownerUserId)))
      .run();

    const updated = toLinkedServerView(this.getOwnedLinkedServerOrThrow(ownerUserId, linkedServerId));
    return {
      server: updated,
      oidcClientSecret,
      oidcIssuer,
      oidcEnvSnippet: formatOidcEnvSnippet({
        displayName: this.config.displayName,
        oidcProviderId: updated.oidcProviderId,
        oidcIssuer,
        oidcClientId: updated.oidcClientId,
        oidcClientSecret,
      }),
    };
  }

  deleteLinkedServer(ownerUserId: string, linkedServerId: string): { deleted: true; id: string } {
    const existing = this.getOwnedLinkedServerOrThrow(ownerUserId, linkedServerId);
    this.db
      .delete(userLinkedServers)
      .where(and(eq(userLinkedServers.id, existing.id), eq(userLinkedServers.ownerUserId, ownerUserId)))
      .run();
    return { deleted: true, id: existing.id };
  }

  private getOwnedLinkedServerOrThrow(
    ownerUserId: string,
    linkedServerId: string,
  ): typeof userLinkedServers.$inferSelect {
    const row = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.id, linkedServerId))
      .get();
    if (!row) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Linked server '${linkedServerId}' not found`,
      });
    }
    if (row.ownerUserId !== ownerUserId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Only the owner of this linked server can manage it',
      });
    }
    return row;
  }

  validateOidcAuthorizeRequest(params: {
    responseType?: string;
    clientId?: string;
    redirectUri?: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    state?: string;
    nonce?: string;
    scope?: string;
  }): ValidatedOidcAuthorizeRequest {
    this.assertIdpEnabled();

    const responseType = params.responseType || 'code';
    if (responseType !== 'code') {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: `Unsupported response_type: ${responseType}`,
      });
    }
    if (!params.clientId || !params.redirectUri || !params.state || !params.nonce) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'client_id, redirect_uri, state, and nonce are required',
      });
    }

    const row = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.oidcClientId, params.clientId))
      .get();
    if (!row) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Unknown OIDC client_id',
      });
    }
    if (params.redirectUri !== row.redirectUri) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'redirect_uri does not match registered linked server callback URL',
      });
    }
    if (
      params.codeChallengeMethod !== 'S256' ||
      !params.codeChallenge ||
      !PKCE_CHALLENGE_RE.test(params.codeChallenge)
    ) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Valid S256 code_challenge is required',
      });
    }

    return {
      server: toLinkedServerView(row),
      clientId: row.oidcClientId,
      redirectUri: row.redirectUri,
      scope: params.scope?.trim() || 'openid profile email',
      state: params.state,
      nonce: params.nonce,
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: 'S256',
    };
  }

  issueOidcAuthorizationCodeFromParams(
    params: Parameters<FederationService['validateOidcAuthorizeRequest']>[0],
    userId: string,
    authProvenance?: AuthProvenance,
  ): { code: string; state: string; redirectUrl: string; expiresAtMs: number } {
    const validated = this.validateOidcAuthorizeRequest(params);
    return this.issueOidcAuthorizationCode(validated, userId, authProvenance);
  }

  issueOidcAuthorizationCode(
    validated: ValidatedOidcAuthorizeRequest,
    userId: string,
    authProvenance?: AuthProvenance,
  ): { code: string; state: string; redirectUrl: string; expiresAtMs: number } {
    this.assertIdpEnabled();

    const serverRow = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.oidcClientId, validated.clientId))
      .get();
    if (!serverRow) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Unknown OIDC client_id',
      });
    }
    if (!serverRow.allowAnyWisleUser && serverRow.ownerUserId !== userId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'This self-hosted node restricts sign-in to its owner account',
      });
    }

    const now = this.now();
    const code = `oidc_ac_${randomBytes(24).toString('base64url')}`;
    const codeHash = sha256Hex(code);
    const expiresAtMs = now + OIDC_CODE_TTL_MS;
    const provenance = normalizeAuthProvenance(authProvenance);

    this.db.transaction((tx) => {
      tx.insert(oidcIdpCodes)
        .values({
          codeHash,
          clientId: validated.clientId,
          userId,
          redirectUri: validated.redirectUri,
          scope: validated.scope,
          nonce: validated.nonce,
          codeChallenge: validated.codeChallenge,
          codeChallengeMethod: 'S256',
          authMethod: provenance.method,
          authProviderId: provenance.providerId,
          authExternalSubject: provenance.externalSubject,
          authVerifiedEmail: provenance.verifiedEmail,
          expiresAtMs,
          consumedAtMs: null,
          createdAtMs: now,
        })
        .run();

      tx.update(userLinkedServers)
        .set({ lastUsedAtMs: now })
        .where(eq(userLinkedServers.id, serverRow.id))
        .run();
    });

    const redirectUrl = `${validated.redirectUri}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(validated.state)}`;
    return {
      code,
      state: validated.state,
      redirectUrl,
      expiresAtMs,
    };
  }

  async getJwksDocument(): Promise<{ keys: JWK[] }> {
    this.assertIdpEnabled();
    await this.getOrCreateSigningKey();
    const activeRows = this.db
      .select()
      .from(oidcIdpKeys)
      .where(eq(oidcIdpKeys.active, true))
      .orderBy(desc(oidcIdpKeys.createdAtMs))
      .all();

    return {
      keys: activeRows.map((row) => JSON.parse(row.publicJwkJson) as JWK),
    };
  }

  private resolveOidcClaims(
    userId: string,
    authProvenance: AuthProvenance,
    issuer: string,
  ): OidcClaimsPayload {
    const userRow = this.identity.getUserById(userId);
    if (!userRow) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'User account not found',
      });
    }
    const provenance = normalizeAuthProvenance(authProvenance);
    const currentVerifiedEmail =
      provenance.method === 'external_oauth' &&
      provenance.verifiedEmail &&
      !provenance.verifiedEmail.endsWith(NOREPLY_EMAIL_SUFFIX)
        ? provenance.verifiedEmail
        : null;
    const emailVerified = Boolean(currentVerifiedEmail);

    let picture: string | undefined;
    if (userRow.avatarUrl) {
      const rawAvatar = userRow.avatarUrl.trim();
      if (/^https?:\/\//i.test(rawAvatar)) {
        picture = rawAvatar;
      } else if (rawAvatar.startsWith('/')) {
        picture = `${issuer.replace(/\/+$/, '')}${rawAvatar}`;
      }
    }

    return {
      sub: userRow.id,
      preferred_username: userRow.username,
      name: userRow.displayName,
      ...(picture ? { picture } : {}),
      email_verified: emailVerified,
      ...(currentVerifiedEmail ? { email: currentVerifiedEmail } : {}),
      wisle_auth_method:
        provenance.method === 'external_oauth' ? 'external_oauth' : 'password',
      ...(provenance.method === 'external_oauth' && provenance.providerId
        ? { wisle_auth_provider: provenance.providerId }
        : {}),
      ...(currentVerifiedEmail ? { wisle_admin_verified_email: currentVerifiedEmail } : {}),
    };
  }

  async exchangeOidcAuthorizationCode(
    input: {
      grantType?: string;
      code?: string;
      redirectUri?: string;
      clientId?: string;
      clientSecret?: string;
      codeVerifier?: string;
    },
    issuer: string,
  ): Promise<{
    access_token: string;
    token_type: 'Bearer';
    expires_in: number;
    id_token: string;
    scope: string;
  }> {
    this.assertIdpEnabled();

    if (input.grantType !== 'authorization_code') {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Unsupported grant_type; expected authorization_code',
      });
    }
    if (
      !input.clientId ||
      !input.clientSecret ||
      !input.code ||
      !input.redirectUri ||
      !input.codeVerifier
    ) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Missing required token request parameters',
      });
    }

    const clientRow = this.db
      .select()
      .from(userLinkedServers)
      .where(eq(userLinkedServers.oidcClientId, input.clientId))
      .get();
    if (
      !clientRow ||
      !constantTimeHexEqual(clientRow.oidcClientSecretHash, sha256Hex(input.clientSecret))
    ) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Invalid OIDC client_id or client_secret',
      });
    }

    if (input.redirectUri !== clientRow.redirectUri) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'redirect_uri mismatch',
      });
    }

    const codeHash = sha256Hex(input.code);
    const codeRow = this.db
      .select()
      .from(oidcIdpCodes)
      .where(eq(oidcIdpCodes.codeHash, codeHash))
      .get();
    const now = this.now();

    if (
      !codeRow ||
      codeRow.clientId !== clientRow.oidcClientId ||
      codeRow.redirectUri !== clientRow.redirectUri ||
      codeRow.consumedAtMs !== null ||
      codeRow.expiresAtMs <= now
    ) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'OIDC authorization code is missing, expired, mismatched, or already consumed',
      });
    }

    if (!verifyPkceS256(input.codeVerifier, codeRow.codeChallenge)) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Invalid PKCE code_verifier',
      });
    }

    const consumed = this.db
      .update(oidcIdpCodes)
      .set({ consumedAtMs: now })
      .where(
        and(
          eq(oidcIdpCodes.codeHash, codeHash),
          isNull(oidcIdpCodes.consumedAtMs),
          gt(oidcIdpCodes.expiresAtMs, now),
        ),
      )
      .run();
    if (consumed.changes !== 1) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'OIDC authorization code already consumed',
      });
    }

    const provenance = provenanceFromRow(codeRow);
    const claims = this.resolveOidcClaims(codeRow.userId, provenance, issuer);
    const signingKey = await this.getOrCreateSigningKey();

    const idToken = await new SignJWT({
      nonce: codeRow.nonce,
      preferred_username: claims.preferred_username,
      name: claims.name,
      ...(claims.picture !== undefined ? { picture: claims.picture } : {}),
      email_verified: claims.email_verified,
      wisle_auth_method: claims.wisle_auth_method,
      ...(claims.wisle_auth_provider !== undefined
        ? { wisle_auth_provider: claims.wisle_auth_provider }
        : {}),
      ...(claims.wisle_admin_verified_email !== undefined
        ? { wisle_admin_verified_email: claims.wisle_admin_verified_email }
        : {}),
      ...(claims.email !== undefined ? { email: claims.email } : {}),
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: signingKey.kid })
      .setIssuer(issuer)
      .setSubject(claims.sub)
      .setAudience(clientRow.oidcClientId)
      .setJti(`idt_${randomBytes(12).toString('hex')}`)
      .setIssuedAt()
      .setExpirationTime(`${OIDC_TOKEN_TTL_SEC}s`)
      .sign(signingKey.privateKey);

    const accessToken = await new SignJWT({
      scope: codeRow.scope,
      token_use: 'oidc_userinfo',
      auth_method: provenance.method,
      ...(provenance.providerId ? { auth_provider_id: provenance.providerId } : {}),
      ...(provenance.externalSubject
        ? { auth_external_subject: provenance.externalSubject }
        : {}),
      ...(provenance.verifiedEmail ? { auth_verified_email: provenance.verifiedEmail } : {}),
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: signingKey.kid })
      .setIssuer(issuer)
      .setSubject(claims.sub)
      .setAudience(OIDC_USERINFO_AUDIENCE)
      .setJti(`oat_${randomBytes(12).toString('hex')}`)
      .setIssuedAt()
      .setExpirationTime(`${OIDC_TOKEN_TTL_SEC}s`)
      .sign(signingKey.privateKey);

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: OIDC_TOKEN_TTL_SEC,
      id_token: idToken,
      scope: codeRow.scope,
    };
  }

  async resolveUserInfoFromToken(
    accessToken: string,
    expectedIssuer: string,
  ): Promise<OidcClaimsPayload> {
    this.assertIdpEnabled();
    await this.getOrCreateSigningKey();

    const activeRows = this.db
      .select()
      .from(oidcIdpKeys)
      .where(eq(oidcIdpKeys.active, true))
      .all();

    let verifiedSub = '';
    let verifiedPayload: Record<string, unknown> | null = null;
    let verified = false;
    for (const row of activeRows) {
      try {
        const pubJwk = JSON.parse(row.publicJwkJson) as JWK;
        const pubKey = (await importJWK(pubJwk, 'RS256')) as CryptoKey;
        const result = await jwtVerify(accessToken, pubKey, {
          algorithms: ['RS256'],
          issuer: expectedIssuer,
          audience: OIDC_USERINFO_AUDIENCE,
        });
        if (typeof result.payload.sub === 'string' && result.payload.sub) {
          verifiedSub = result.payload.sub;
          verifiedPayload = result.payload as Record<string, unknown>;
          verified = true;
          break;
        }
      } catch {
        // Try next active JWK if rotated
      }
    }

    if (!verified || !verifiedSub || !verifiedPayload) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Invalid or expired OIDC userinfo token',
      });
    }

    const tokenProvenance = normalizeAuthProvenance({
      method:
        typeof verifiedPayload.auth_method === 'string'
          ? (verifiedPayload.auth_method as AuthMethod)
          : 'password',
      providerId:
        typeof verifiedPayload.auth_provider_id === 'string'
          ? verifiedPayload.auth_provider_id
          : null,
      externalSubject:
        typeof verifiedPayload.auth_external_subject === 'string'
          ? verifiedPayload.auth_external_subject
          : null,
      verifiedEmail:
        typeof verifiedPayload.auth_verified_email === 'string'
          ? verifiedPayload.auth_verified_email
          : null,
    });
    return this.resolveOidcClaims(verifiedSub, tokenProvenance, expectedIssuer);
  }

  private async getOrCreateSigningKey(): Promise<LoadedSigningKey> {
    if (this.cachedSigningKey) {
      return this.cachedSigningKey;
    }

    const loadPromise = (async (): Promise<LoadedSigningKey> => {
      const existing = this.db
        .select()
        .from(oidcIdpKeys)
        .where(eq(oidcIdpKeys.active, true))
        .orderBy(desc(oidcIdpKeys.createdAtMs))
        .get();

      if (existing) {
        return this.loadSigningKeyFromRow(existing);
      }

      const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true });
      const kid = `oidc_${randomBytes(12).toString('hex')}`;
      const rawPubJwk = await exportJWK(publicKey);
      const rawPrivJwk = await exportJWK(privateKey);

      const publicJwk: JWK = { ...rawPubJwk, kid, use: 'sig', alg: 'RS256' };
      const privateJwk: JWK = { ...rawPrivJwk, kid, use: 'sig', alg: 'RS256' };

      const encryptedPriv = encryptCredentialPayload(this.config.credentialsMasterKey, privateJwk, {
        credentialId: kid,
        scope: 'oidc_idp_key',
        ownerUserId: 'system',
        spaceId: null,
      });

      this.db
        .insert(oidcIdpKeys)
        .values({
          kid,
          alg: 'RS256',
          publicJwkJson: JSON.stringify(publicJwk),
          privateJwkEncJson: JSON.stringify(encryptedPriv),
          active: true,
          createdAtMs: this.now(),
        })
        .onConflictDoNothing()
        .run();

      const reloaded = this.db
        .select()
        .from(oidcIdpKeys)
        .where(eq(oidcIdpKeys.active, true))
        .orderBy(desc(oidcIdpKeys.createdAtMs))
        .get();
      if (!reloaded) {
        throw new AppError({
          code: 'INTERNAL_ERROR',
          status: 500,
          message: 'Failed to persist OIDC signing key',
        });
      }
      return this.loadSigningKeyFromRow(reloaded);
    })().catch((err) => {
      this.cachedSigningKey = null;
      throw err;
    });

    this.cachedSigningKey = loadPromise;
    return loadPromise;
  }

  private async loadSigningKeyFromRow(
    row: typeof oidcIdpKeys.$inferSelect,
  ): Promise<LoadedSigningKey> {
    const publicJwk = JSON.parse(row.publicJwkJson) as JWK;
    const encryptedBlob = JSON.parse(row.privateJwkEncJson) as EncryptedBlob;
    const privateJwk = decryptCredentialPayload<JWK>(this.config.credentialsMasterKey, encryptedBlob, {
      credentialId: row.kid,
      scope: 'oidc_idp_key',
      ownerUserId: 'system',
      spaceId: null,
    });
    const privateKey = (await importJWK(privateJwk, 'RS256')) as CryptoKey;
    return {
      kid: row.kid,
      publicJwk,
      privateKey,
    };
  }
}
