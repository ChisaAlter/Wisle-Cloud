import { randomBytes } from 'node:crypto';
import { and, eq, isNull } from 'drizzle-orm';
import { createLocalJWKSet, decodeJwt, jwtVerify, type JSONWebKeySet } from 'jose';
import type {
  ExternalOAuthProviderConfig,
  ExternalOAuthProviderKind,
  WisleCloudConfig,
} from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { externalOAuthStates, oidcIdpExternalStates } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { AuthProvenance } from '../../shared/http.js';
import { IdentityService, toUserSummary, type SpaceSummary, type UserSummary } from '../identity/service.js';
import { computePkceS256Challenge } from './crypto.js';
import {
  isAllowedRedirectUri,
  normalizeAllowedRedirectUri,
  type AuthService,
  type TokenPairResult,
} from './service.js';

const EXTERNAL_OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9\-_]{43,128}$/;
const SAFE_FORWARDED_HOST_RE = /^[A-Za-z0-9.\-:[\]]{1,255}$/;

export interface ExternalProviderSummary {
  id: string;
  name: string;
  kind: ExternalOAuthProviderKind;
  startUrl: string;
}

export interface ExternalOAuthStartResult {
  provider: string;
  name: string;
  kind: ExternalOAuthProviderKind;
  state: string;
  nonce: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  authorizeUrl: string;
  callbackUrl: string;
  redirectUri: string;
  expiresAtMs: number;
}

export interface FederationOidcBridge {
  issueOidcAuthorizationCodeFromParams(
    params: {
      responseType?: string;
      clientId?: string;
      redirectUri?: string;
      codeChallenge?: string;
      codeChallengeMethod?: string;
      state?: string;
      nonce?: string;
      scope?: string;
    },
    userId: string,
    authProvenance?: AuthProvenance,
  ): { code: string; state: string; redirectUrl: string; expiresAtMs: number };
}

export type ExternalOAuthCallbackResult =
  | {
      mode: 'pkce';
      provider: string;
      code: string;
      state: string;
      redirectUrl: string;
      expiresAtMs: number;
      user: UserSummary;
      defaultSpace: SpaceSummary;
      linked: boolean;
      created: boolean;
    }
  | {
      mode: 'oidc_federation';
      provider: string;
      code: string;
      state: string;
      redirectUrl: string;
      expiresAtMs: number;
      user: UserSummary;
      defaultSpace: SpaceSummary;
      linked: boolean;
      created: boolean;
    }
  | ({
      mode: 'session';
      provider: string;
      linked: boolean;
      created: boolean;
    } & TokenPairResult);

interface ResolvedProviderEndpoints {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userInfoEndpoint?: string;
  emailsEndpoint?: string;
  jwksUri?: string;
  issuer?: string;
  scopes: string[];
}

interface NormalizedExternalProfile {
  subject: string;
  email: string | null;
  emailVerified: boolean;
  adminVerifiedEmail: string | null;
  usernameHint?: string;
  displayName?: string;
}

function assertHttpOrHttpsUrl(raw: string, fieldName: string): void {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must be a valid URL`,
    });
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must use http or https protocol`,
    });
  }
}

export function resolveExternalRequestOrigin(
  url: string,
  headers: Record<string, string | undefined>,
  config: WisleCloudConfig,
): string {
  if (config.publicOrigin) {
    return new URL(config.publicOrigin).origin;
  }
  const requestOrigin = new URL(url).origin;
  if (!config.trustProxyHeaders) {
    return requestOrigin;
  }

  const fwdProto = headers['x-forwarded-proto']?.split(',')[0]?.trim().toLowerCase();
  const fwdHost = headers['x-forwarded-host']?.split(',')[0]?.trim();
  if (!fwdProto && !fwdHost) {
    return requestOrigin;
  }
  if (
    (fwdProto !== 'http' && fwdProto !== 'https') ||
    !fwdHost ||
    !SAFE_FORWARDED_HOST_RE.test(fwdHost)
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid forwarded proxy headers',
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(`${fwdProto}://${fwdHost}`);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid forwarded origin URL',
    });
  }
  if (parsed.username !== '' || parsed.password !== '' || parsed.host !== fwdHost) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Untrusted forwarded proxy host',
    });
  }
  return parsed.origin;
}

function defaultScopesForKind(kind: ExternalOAuthProviderKind): string[] {
  if (kind === 'github') return ['read:user', 'user:email'];
  return ['openid', 'email', 'profile'];
}

function normalizeIssuer(value: string): string {
  return value.trim().replace(/\/+$/, '');
}

function matchesExpectedIssuer(
  actual: unknown,
  expected: string,
  kind: ExternalOAuthProviderKind,
): boolean {
  if (typeof actual !== 'string' || !actual.trim()) return false;
  const normActual = normalizeIssuer(actual);
  const normExpected = normalizeIssuer(expected);
  if (normActual === normExpected) return true;
  if (
    kind === 'google' &&
    normExpected === 'https://accounts.google.com' &&
    normActual === 'accounts.google.com'
  ) {
    return true;
  }
  return false;
}

export class ExternalOAuthService {
  private readonly fetchImpl: typeof fetch;
  private readonly federationBridge?: FederationOidcBridge;
  private readonly providerMap = new Map<string, ExternalOAuthProviderConfig>();
  private readonly discoveryCache = new Map<string, Promise<ResolvedProviderEndpoints>>();

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly authService: AuthService,
    deps: { fetchImpl?: typeof fetch; federationBridge?: FederationOidcBridge } = {},
  ) {
    this.fetchImpl = deps.fetchImpl ?? globalThis.fetch;
    this.federationBridge = deps.federationBridge;
    for (const provider of config.externalOAuthProviders) {
      if (this.isProviderUsable(provider)) {
        this.providerMap.set(provider.id, provider);
      }
    }
  }

  private isProviderUsable(provider: ExternalOAuthProviderConfig): boolean {
    if (!provider.clientId) return false;
    if (provider.kind === 'oidc') {
      return Boolean(
        (provider.authorizationEndpoint && provider.tokenEndpoint) || provider.issuer,
      );
    }
    return true;
  }

  listProviders(): ExternalProviderSummary[] {
    return Array.from(this.providerMap.values()).map((p) => ({
      id: p.id,
      name: p.name,
      kind: p.kind,
      startUrl: `/api/v1/auth/external/${encodeURIComponent(p.id)}/start`,
    }));
  }

  private getProviderOrThrow(providerId: string): ExternalOAuthProviderConfig {
    const provider = this.providerMap.get(providerId);
    if (!provider) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 404,
        message: `External OAuth provider '${providerId}' is not enabled on this server`,
      });
    }
    return provider;
  }

  private async resolveEndpoints(
    provider: ExternalOAuthProviderConfig,
  ): Promise<ResolvedProviderEndpoints> {
    if (provider.kind === 'github') {
      return {
        authorizationEndpoint:
          provider.authorizationEndpoint ?? 'https://github.com/login/oauth/authorize',
        tokenEndpoint: provider.tokenEndpoint ?? 'https://github.com/login/oauth/access_token',
        userInfoEndpoint: provider.userInfoEndpoint ?? 'https://api.github.com/user',
        emailsEndpoint: provider.emailsEndpoint ?? 'https://api.github.com/user/emails',
        scopes: provider.scopes ?? defaultScopesForKind('github'),
      };
    }

    if (provider.kind === 'google') {
      return {
        authorizationEndpoint:
          provider.authorizationEndpoint ?? 'https://accounts.google.com/o/oauth2/v2/auth',
        tokenEndpoint: provider.tokenEndpoint ?? 'https://oauth2.googleapis.com/token',
        userInfoEndpoint:
          provider.userInfoEndpoint ?? 'https://openidconnect.googleapis.com/v1/userinfo',
        jwksUri: provider.jwksUri,
        issuer: provider.issuer ?? 'https://accounts.google.com',
        scopes: provider.scopes ?? defaultScopesForKind('google'),
      };
    }

    // Generic OIDC: use explicit endpoints if provided, otherwise run OIDC discovery from issuer.
    if (provider.authorizationEndpoint && provider.tokenEndpoint) {
      return {
        authorizationEndpoint: provider.authorizationEndpoint,
        tokenEndpoint: provider.tokenEndpoint,
        userInfoEndpoint: provider.userInfoEndpoint,
        jwksUri: provider.jwksUri,
        issuer: provider.issuer,
        scopes: provider.scopes ?? defaultScopesForKind('oidc'),
      };
    }

    if (!provider.issuer) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 500,
        message: `OIDC provider '${provider.id}' lacks endpoints and issuer`,
      });
    }

    const cached = this.discoveryCache.get(provider.id);
    if (cached) {
      return cached;
    }

    const discoveryPromise = (async (): Promise<ResolvedProviderEndpoints> => {
      const discoveryUrl = `${normalizeIssuer(provider.issuer!)}/.well-known/openid-configuration`;
      const res = await this.fetchImpl(discoveryUrl, {
        headers: { accept: 'application/json' },
      });
      if (!res.ok) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 502,
          message: `OIDC discovery failed for '${provider.id}' (HTTP ${res.status})`,
        });
      }
      const doc = (await res.json()) as Record<string, unknown>;
      const authorizationEndpoint =
        provider.authorizationEndpoint ??
        (typeof doc.authorization_endpoint === 'string' ? doc.authorization_endpoint : '');
      const tokenEndpoint =
        provider.tokenEndpoint ??
        (typeof doc.token_endpoint === 'string' ? doc.token_endpoint : '');
      const userInfoEndpoint =
        provider.userInfoEndpoint ??
        (typeof doc.userinfo_endpoint === 'string' ? doc.userinfo_endpoint : undefined);
      const jwksUri =
        provider.jwksUri ??
        (typeof doc.jwks_uri === 'string' ? doc.jwks_uri : undefined);

      if (!authorizationEndpoint || !tokenEndpoint) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 502,
          message: `OIDC discovery document missing required endpoints for '${provider.id}'`,
        });
      }
      assertHttpOrHttpsUrl(authorizationEndpoint, 'authorization_endpoint');
      assertHttpOrHttpsUrl(tokenEndpoint, 'token_endpoint');
      if (userInfoEndpoint) assertHttpOrHttpsUrl(userInfoEndpoint, 'userinfo_endpoint');
      if (jwksUri) assertHttpOrHttpsUrl(jwksUri, 'jwks_uri');

      return {
        authorizationEndpoint,
        tokenEndpoint,
        userInfoEndpoint,
        jwksUri,
        issuer: typeof doc.issuer === 'string' ? doc.issuer : provider.issuer,
        scopes: provider.scopes ?? defaultScopesForKind('oidc'),
      };
    })().catch((err) => {
      this.discoveryCache.delete(provider.id);
      throw err;
    });

    this.discoveryCache.set(provider.id, discoveryPromise);
    return discoveryPromise;
  }

  private async prepareUpstreamStart(providerId: string, requestOrigin: string) {
    const provider = this.getProviderOrThrow(providerId);
    const endpoints = await this.resolveEndpoints(provider);
    const origin = new URL(requestOrigin).origin;
    const callbackUrl = `${origin}/api/v1/auth/external/${encodeURIComponent(provider.id)}/callback`;

    const state = `eoa_${randomBytes(24).toString('base64url')}`;
    const nonce = randomBytes(24).toString('base64url');
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = computePkceS256Challenge(codeVerifier);
    const now = Date.now();
    const expiresAtMs = now + EXTERNAL_OAUTH_STATE_TTL_MS;

    const authorizeUrl = new URL(endpoints.authorizationEndpoint);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('client_id', provider.clientId);
    authorizeUrl.searchParams.set('redirect_uri', callbackUrl);
    authorizeUrl.searchParams.set('state', state);
    authorizeUrl.searchParams.set('scope', endpoints.scopes.join(' '));
    authorizeUrl.searchParams.set('code_challenge', codeChallenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    if (provider.kind === 'google' || provider.kind === 'oidc') {
      authorizeUrl.searchParams.set('nonce', nonce);
    }

    return {
      provider,
      origin,
      callbackUrl,
      state,
      nonce,
      codeVerifier,
      codeChallenge,
      now,
      expiresAtMs,
      authorizeUrl: authorizeUrl.toString(),
    };
  }

  async startAuth(
    providerId: string,
    requestOrigin: string,
    desktopPkce: {
      clientId?: string;
      redirectUri?: string;
      codeChallenge?: string;
      codeChallengeMethod?: string;
      state?: string;
      scope?: string;
    } = {},
  ): Promise<ExternalOAuthStartResult> {
    const prepared = await this.prepareUpstreamStart(providerId, requestOrigin);

    const hasDesktopContext =
      desktopPkce.redirectUri !== undefined ||
      desktopPkce.codeChallenge !== undefined ||
      desktopPkce.codeChallengeMethod !== undefined ||
      desktopPkce.clientId !== undefined ||
      desktopPkce.state !== undefined;

    let desktopClientId: string | null = null;
    let desktopRedirectUri: string | null = null;
    let desktopCodeChallenge: string | null = null;
    let desktopCodeChallengeMethod: string | null = null;
    let desktopState: string | null = null;
    let desktopScope: string | null = null;

    if (hasDesktopContext) {
      const normDesktopRedirect = normalizeAllowedRedirectUri(desktopPkce.redirectUri, prepared.origin);
      if (!normDesktopRedirect) {
        throw new AppError({
          code: 'AUTH_PKCE_INVALID',
          status: 400,
          message: `Disallowed desktop redirectUri: ${desktopPkce.redirectUri ?? '(missing)'}`,
        });
      }
      const method = desktopPkce.codeChallengeMethod ?? 'S256';
      if (
        method !== 'S256' ||
        !desktopPkce.codeChallenge ||
        !PKCE_CHALLENGE_RE.test(desktopPkce.codeChallenge)
      ) {
        throw new AppError({
          code: 'AUTH_PKCE_INVALID',
          status: 400,
          message: 'Valid S256 codeChallenge is required when redirectUri is provided',
        });
      }
      if (!desktopPkce.state) {
        throw new AppError({
          code: 'AUTH_PKCE_INVALID',
          status: 400,
          message: 'state is required when redirectUri is provided',
        });
      }
      desktopClientId = desktopPkce.clientId || 'wisle-client';
      desktopRedirectUri = normDesktopRedirect;
      desktopCodeChallenge = desktopPkce.codeChallenge;
      desktopCodeChallengeMethod = 'S256';
      desktopState = desktopPkce.state;
      desktopScope =
        desktopPkce.scope ||
        'openid profile space:read space:write credentials:broker devices:tunnel';
    }

    this.db
      .insert(externalOAuthStates)
      .values({
        state: prepared.state,
        providerId: prepared.provider.id,
        nonce: prepared.nonce,
        codeVerifier: prepared.codeVerifier,
        redirectUri: prepared.callbackUrl,
        desktopClientId,
        desktopRedirectUri,
        desktopCodeChallenge,
        desktopCodeChallengeMethod,
        desktopState,
        desktopScope,
        expiresAtMs: prepared.expiresAtMs,
        consumedAtMs: null,
        createdAtMs: prepared.now,
      })
      .run();

    return {
      provider: prepared.provider.id,
      name: prepared.provider.name,
      kind: prepared.provider.kind,
      state: prepared.state,
      nonce: prepared.nonce,
      codeChallenge: prepared.codeChallenge,
      codeChallengeMethod: 'S256',
      authorizeUrl: prepared.authorizeUrl,
      callbackUrl: prepared.callbackUrl,
      redirectUri: prepared.callbackUrl,
      expiresAtMs: prepared.expiresAtMs,
    };
  }

  async startFederationOidcAuth(
    providerId: string,
    requestOrigin: string,
    oidcRequest: {
      clientId: string;
      redirectUri: string;
      codeChallenge: string;
      codeChallengeMethod: 'S256';
      state: string;
      nonce: string;
      scope: string;
    },
  ): Promise<ExternalOAuthStartResult> {
    const prepared = await this.prepareUpstreamStart(providerId, requestOrigin);

    this.db.transaction((tx) => {
      tx.insert(externalOAuthStates)
        .values({
          state: prepared.state,
          providerId: prepared.provider.id,
          nonce: prepared.nonce,
          codeVerifier: prepared.codeVerifier,
          redirectUri: prepared.callbackUrl,
          desktopClientId: null,
          desktopRedirectUri: null,
          desktopCodeChallenge: null,
          desktopCodeChallengeMethod: null,
          desktopState: null,
          desktopScope: null,
          expiresAtMs: prepared.expiresAtMs,
          consumedAtMs: null,
          createdAtMs: prepared.now,
        })
        .run();

      tx.insert(oidcIdpExternalStates)
        .values({
          externalState: prepared.state,
          oidcClientId: oidcRequest.clientId,
          oidcRedirectUri: oidcRequest.redirectUri,
          oidcScope: oidcRequest.scope,
          oidcState: oidcRequest.state,
          oidcNonce: oidcRequest.nonce,
          oidcCodeChallenge: oidcRequest.codeChallenge,
          oidcCodeChallengeMethod: oidcRequest.codeChallengeMethod,
          createdAtMs: prepared.now,
        })
        .run();
    });

    return {
      provider: prepared.provider.id,
      name: prepared.provider.name,
      kind: prepared.provider.kind,
      state: prepared.state,
      nonce: prepared.nonce,
      codeChallenge: prepared.codeChallenge,
      codeChallengeMethod: 'S256',
      authorizeUrl: prepared.authorizeUrl,
      callbackUrl: prepared.callbackUrl,
      redirectUri: prepared.callbackUrl,
      expiresAtMs: prepared.expiresAtMs,
    };
  }

  private async exchangeCode(
    provider: ExternalOAuthProviderConfig,
    endpoints: ResolvedProviderEndpoints,
    input: { code: string; redirectUri: string; codeVerifier: string },
  ): Promise<{ accessToken: string; idToken?: string }> {
    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code: input.code,
      redirect_uri: input.redirectUri,
      client_id: provider.clientId,
      code_verifier: input.codeVerifier,
    });
    if (provider.clientSecret) {
      form.set('client_secret', provider.clientSecret);
    }

    const res = await this.fetchImpl(endpoints.tokenEndpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: form.toString(),
    });

    let payload: Record<string, unknown> = {};
    try {
      const parsed = (await res.json()) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        payload = parsed as Record<string, unknown>;
      }
    } catch {
      payload = {};
    }

    if (!res.ok) {
      const errDetail =
        typeof payload.error_description === 'string'
          ? payload.error_description
          : typeof payload.error === 'string'
            ? payload.error
            : `HTTP ${res.status}`;
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: `External OAuth token exchange failed (${provider.id}): ${errDetail}`,
      });
    }

    const accessToken = typeof payload.access_token === 'string' ? payload.access_token : '';
    if (!accessToken) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: `External OAuth token response missing access_token (${provider.id})`,
      });
    }

    return {
      accessToken,
      idToken: typeof payload.id_token === 'string' ? payload.id_token : undefined,
    };
  }

  private async fetchGithubProfile(
    endpoints: ResolvedProviderEndpoints,
    accessToken: string,
  ): Promise<NormalizedExternalProfile> {
    const userRes = await this.fetchImpl(endpoints.userInfoEndpoint!, {
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: 'application/vnd.github+json',
        'user-agent': 'Wisle-Cloud/1.0',
      },
    });
    if (!userRes.ok) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: `Failed to fetch GitHub user profile (HTTP ${userRes.status})`,
      });
    }
    const userData = (await userRes.json()) as Record<string, unknown>;
    const rawId = userData.id ?? userData.sub;
    const subject = rawId !== undefined && rawId !== null ? String(rawId).trim() : '';
    if (!subject) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'GitHub user profile missing id',
      });
    }

    let email: string | null = null;
    let emailVerified = false;

    if (endpoints.emailsEndpoint) {
      try {
        const emailsRes = await this.fetchImpl(endpoints.emailsEndpoint, {
          headers: {
            authorization: `Bearer ${accessToken}`,
            accept: 'application/vnd.github+json',
            'user-agent': 'Wisle-Cloud/1.0',
          },
        });
        if (emailsRes.ok) {
          const emailsList = (await emailsRes.json()) as unknown;
          if (Array.isArray(emailsList)) {
            const entries = emailsList.filter(
              (item): item is { email: string; primary?: boolean; verified?: boolean } =>
                Boolean(item && typeof item === 'object' && typeof (item as { email?: unknown }).email === 'string'),
            );
            const verifiedPrimary = entries.find((e) => e.primary === true && e.verified === true);
            const anyVerified = entries.find((e) => e.verified === true);
            const chosen = verifiedPrimary ?? anyVerified;
            if (chosen) {
              email = chosen.email.trim().toLowerCase();
              emailVerified = true;
            } else if (entries.length > 0) {
              // Explicitly saw emails from GitHub, none verified -> keep email to fail-closed!
              const primaryUnverified = entries.find((e) => e.primary === true) ?? entries[0]!;
              email = primaryUnverified.email.trim().toLowerCase();
              emailVerified = false;
            }
          }
        }
      } catch {
        // If emails endpoint fails transiently or isn't mocked, fall back strictly to /user flags below
      }
    }

    if (email === null && typeof userData.email === 'string' && userData.email.trim()) {
      email = userData.email.trim().toLowerCase();
      emailVerified = userData.email_verified === true;
    }

    const cleanEmail = email?.trim().toLowerCase() || null;
    const adminVerifiedEmail =
      emailVerified === true &&
      cleanEmail &&
      !cleanEmail.endsWith('@users.noreply.wisle.local')
        ? cleanEmail
        : null;

    return {
      subject,
      email: cleanEmail,
      emailVerified,
      adminVerifiedEmail,
      usernameHint: typeof userData.login === 'string' ? userData.login : undefined,
      displayName: typeof userData.name === 'string' ? userData.name : undefined,
    };
  }

  private async verifyOidcIdToken(
    provider: ExternalOAuthProviderConfig,
    endpoints: ResolvedProviderEndpoints,
    idToken: string,
    expectedNonce: string,
  ): Promise<Record<string, unknown>> {
    let claims: Record<string, unknown>;
    if (endpoints.jwksUri) {
      const jwksRes = await this.fetchImpl(endpoints.jwksUri, {
        headers: { accept: 'application/json' },
      });
      if (!jwksRes.ok) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: `Failed to fetch OIDC JWKS (HTTP ${jwksRes.status})`,
        });
      }
      const jwksJson = (await jwksRes.json()) as JSONWebKeySet;
      const keySet = createLocalJWKSet(jwksJson);
      const verified = await jwtVerify(idToken, keySet, {
        audience: provider.clientId,
      });
      claims = verified.payload as Record<string, unknown>;
    } else {
      try {
        claims = decodeJwt(idToken) as Record<string, unknown>;
      } catch {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Malformed OIDC id_token',
        });
      }
      const nowSec = Math.floor(Date.now() / 1000);
      if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
        throw new AppError({
          code: 'AUTH_TOKEN_EXPIRED',
          status: 401,
          message: 'OIDC id_token expired or missing exp',
        });
      }
      const aud = claims.aud;
      const audMatches =
        aud === provider.clientId || (Array.isArray(aud) && aud.includes(provider.clientId));
      if (!audMatches) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'OIDC id_token audience mismatch',
        });
      }
    }

    const expectedIssuer = endpoints.issuer ?? provider.issuer;
    if (expectedIssuer && !matchesExpectedIssuer(claims.iss, expectedIssuer, provider.kind)) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'OIDC id_token issuer mismatch',
      });
    }

    if (claims.nonce !== expectedNonce) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 401,
        message: 'OIDC id_token nonce mismatch',
      });
    }

    return claims;
  }

  private async fetchOidcProfile(
    provider: ExternalOAuthProviderConfig,
    endpoints: ResolvedProviderEndpoints,
    tokens: { accessToken: string; idToken?: string },
    expectedNonce: string,
  ): Promise<NormalizedExternalProfile> {
    let idClaims: Record<string, unknown> | null = null;
    if (tokens.idToken) {
      idClaims = await this.verifyOidcIdToken(
        provider,
        endpoints,
        tokens.idToken,
        expectedNonce,
      );
    }

    let userInfoClaims: Record<string, unknown> | null = null;
    if (endpoints.userInfoEndpoint) {
      const res = await this.fetchImpl(endpoints.userInfoEndpoint, {
        headers: {
          authorization: `Bearer ${tokens.accessToken}`,
          accept: 'application/json',
        },
      });
      if (!res.ok) {
        if (!idClaims) {
          throw new AppError({
            code: 'AUTH_INVALID_CREDENTIALS',
            status: 401,
            message: `Failed to fetch OIDC userinfo (HTTP ${res.status})`,
          });
        }
      } else {
        let parsedBody: unknown;
        try {
          parsedBody = await res.json();
        } catch {
          throw new AppError({
            code: 'AUTH_INVALID_CREDENTIALS',
            status: 401,
            message: `OIDC userinfo returned invalid JSON (${provider.id})`,
          });
        }
        if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
          throw new AppError({
            code: 'AUTH_INVALID_CREDENTIALS',
            status: 401,
            message: `OIDC userinfo payload must be a JSON object (${provider.id})`,
          });
        }
        userInfoClaims = parsedBody as Record<string, unknown>;
      }
    }

    if (!idClaims && !userInfoClaims) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: `Provider '${provider.id}' returned neither id_token nor userinfo claims`,
      });
    }

    const idSub =
      idClaims && typeof idClaims.sub === 'string' ? idClaims.sub.trim() : '';
    if (idClaims && !idSub) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: `OIDC id_token missing sub (${provider.id})`,
      });
    }

    let infoSub = '';
    if (userInfoClaims !== null) {
      if (typeof userInfoClaims !== 'object' || Array.isArray(userInfoClaims)) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: `OIDC userinfo payload must be a JSON object (${provider.id})`,
        });
      }
      infoSub =
        typeof userInfoClaims.sub === 'string' ? userInfoClaims.sub.trim() : '';
      if (!infoSub) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: `OIDC userinfo missing required sub claim (${provider.id})`,
        });
      }
      if (idClaims && idSub !== infoSub) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'OIDC userinfo subject does not match id_token subject',
        });
      }
    }

    const merged = { ...(userInfoClaims ?? {}), ...(idClaims ?? {}) };
    const subject = idClaims ? idSub : infoSub;
    if (!subject) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: `External OIDC profile missing sub (${provider.id})`,
      });
    }

    const normalizeEmailClaim = (claims: Record<string, unknown> | null): string | null =>
      claims && typeof claims.email === 'string' && claims.email.trim()
        ? claims.email.trim().toLowerCase()
        : null;
    const idEmail = normalizeEmailClaim(idClaims);
    const infoEmail = normalizeEmailClaim(userInfoClaims);
    const verifiedInId = idClaims ? idClaims.email_verified : undefined;
    const verifiedInInfo = userInfoClaims ? userInfoClaims.email_verified : undefined;

    // Pair email and email_verified strictly per source address so userinfo verified=true
    // cannot endorse a different id_token email (or an email missing from that claim source).
    let rawEmail: string | null = null;
    let emailVerified = false;
    if (idEmail && infoEmail) {
      rawEmail = idEmail;
      if (idEmail === infoEmail) {
        emailVerified =
          (verifiedInId === true || verifiedInInfo === true) &&
          verifiedInId !== false &&
          verifiedInInfo !== false;
      } else {
        emailVerified = false;
      }
    } else if (idEmail) {
      rawEmail = idEmail;
      emailVerified = verifiedInId === true && verifiedInInfo !== false;
    } else if (infoEmail) {
      rawEmail = infoEmail;
      emailVerified = verifiedInInfo === true && verifiedInId !== false;
    }

    let adminVerifiedEmail =
      emailVerified === true &&
      rawEmail &&
      !rawEmail.endsWith('@users.noreply.wisle.local')
        ? rawEmail
        : null;

    const validateWisleAdminProvenance = (claims: Record<string, unknown> | null): boolean => {
      if (!claims) return true;
      const hasAuthMethod = claims.wisle_auth_method !== undefined;
      const hasAdminEmail = claims.wisle_admin_verified_email !== undefined;
      if (!hasAuthMethod && !hasAdminEmail) {
        return true;
      }
      if (claims.wisle_auth_method !== 'external_oauth') {
        return false;
      }
      const claimedAdminEmail =
        typeof claims.wisle_admin_verified_email === 'string'
          ? claims.wisle_admin_verified_email.trim().toLowerCase()
          : '';
      return Boolean(claimedAdminEmail && rawEmail && claimedAdminEmail === rawEmail);
    };

    if (
      !validateWisleAdminProvenance(idClaims) ||
      !validateWisleAdminProvenance(userInfoClaims)
    ) {
      adminVerifiedEmail = null;
    }

    return {
      subject,
      email: rawEmail,
      emailVerified,
      adminVerifiedEmail,
      usernameHint:
        typeof merged.preferred_username === 'string'
          ? merged.preferred_username
          : typeof merged.nickname === 'string'
            ? merged.nickname
            : undefined,
      displayName: typeof merged.name === 'string' ? merged.name : undefined,
    };
  }

  async handleCallback(
    providerId: string,
    input: {
      state?: string;
      code?: string;
      error?: string;
      errorDescription?: string;
      requestOrigin?: string;
    },
  ): Promise<ExternalOAuthCallbackResult> {
    if (!input.state) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Missing external OAuth state parameter',
      });
    }

    const row = this.db
      .select()
      .from(externalOAuthStates)
      .where(
        and(
          eq(externalOAuthStates.state, input.state),
          eq(externalOAuthStates.providerId, providerId),
        ),
      )
      .get();

    const now = Date.now();
    if (!row || row.consumedAtMs !== null || row.expiresAtMs <= now) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'External OAuth state is missing, mismatched, expired, or already consumed',
      });
    }

    const claimed = this.db
      .update(externalOAuthStates)
      .set({ consumedAtMs: now })
      .where(
        and(
          eq(externalOAuthStates.state, input.state),
          eq(externalOAuthStates.providerId, providerId),
          isNull(externalOAuthStates.consumedAtMs),
        ),
      )
      .run();

    if (claimed.changes !== 1) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'External OAuth state already consumed',
      });
    }

    if (input.error) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: `Upstream OAuth error (${providerId}): ${input.errorDescription || input.error}`,
      });
    }

    if (!input.code) {
      throw new AppError({
        code: 'AUTH_PKCE_INVALID',
        status: 400,
        message: 'Missing upstream OAuth authorization code',
      });
    }

    const provider = this.getProviderOrThrow(providerId);
    const endpoints = await this.resolveEndpoints(provider);

    const tokens = await this.exchangeCode(provider, endpoints, {
      code: input.code,
      redirectUri: row.redirectUri,
      codeVerifier: row.codeVerifier,
    });

    const profile =
      provider.kind === 'github'
        ? await this.fetchGithubProfile(endpoints, tokens.accessToken)
        : await this.fetchOidcProfile(provider, endpoints, tokens, row.nonce);

    const resolved = this.identity.resolveOrCreateExternalUser({
      providerId: provider.id,
      kind: provider.kind,
      subject: profile.subject,
      email: profile.email,
      emailVerified: profile.emailVerified,
      usernameHint: profile.usernameHint,
      displayName: profile.displayName,
    });

    const externalProvenance: AuthProvenance = {
      method: 'external_oauth',
      providerId: provider.id,
      externalSubject: profile.subject.trim(),
      verifiedEmail: profile.adminVerifiedEmail,
    };

    const fedRow = this.db
      .select()
      .from(oidcIdpExternalStates)
      .where(eq(oidcIdpExternalStates.externalState, row.state))
      .get();
    if (fedRow) {
      if (!this.federationBridge) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'OIDC federation IdP is not enabled on this server',
        });
      }
      const issued = this.federationBridge.issueOidcAuthorizationCodeFromParams(
        {
          responseType: 'code',
          clientId: fedRow.oidcClientId,
          redirectUri: fedRow.oidcRedirectUri,
          codeChallenge: fedRow.oidcCodeChallenge,
          codeChallengeMethod: fedRow.oidcCodeChallengeMethod,
          state: fedRow.oidcState,
          nonce: fedRow.oidcNonce,
          scope: fedRow.oidcScope,
        },
        resolved.user.id,
        externalProvenance,
      );
      return {
        mode: 'oidc_federation',
        provider: provider.id,
        ...issued,
        user: toUserSummary(resolved.user),
        defaultSpace: resolved.defaultSpace,
        linked: resolved.linked,
        created: resolved.created,
      };
    }

    if (
      row.desktopRedirectUri &&
      row.desktopCodeChallenge &&
      row.desktopCodeChallengeMethod &&
      row.desktopClientId &&
      row.desktopState
    ) {
      let allowedOrigin = input.requestOrigin;
      if (!allowedOrigin) {
        try {
          allowedOrigin = new URL(row.redirectUri).origin;
        } catch {
          allowedOrigin = undefined;
        }
      }
      const issued = this.authService.issuePkceCode({
        userId: resolved.user.id,
        spaceId: resolved.defaultSpace.id,
        clientId: row.desktopClientId,
        redirectUri: row.desktopRedirectUri,
        codeChallenge: row.desktopCodeChallenge,
        codeChallengeMethod: row.desktopCodeChallengeMethod,
        scope: row.desktopScope ?? undefined,
        state: row.desktopState,
        allowedOrigin,
        authProvenance: externalProvenance,
      });
      return {
        mode: 'pkce',
        provider: provider.id,
        ...issued,
        user: toUserSummary(resolved.user),
        defaultSpace: resolved.defaultSpace,
        linked: resolved.linked,
        created: resolved.created,
      };
    }

    const sessionTokens = await this.authService.issueSessionTokensForUser(
      resolved.user.id,
      resolved.defaultSpace.id,
      externalProvenance,
    );
    return {
      mode: 'session',
      provider: provider.id,
      linked: resolved.linked,
      created: resolved.created,
      ...sessionTokens,
    };
  }
}
