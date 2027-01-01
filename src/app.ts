import { cloudFeatures } from './modules/runtime/capabilities.js';
import { existsSync } from 'node:fs';
import type { Server as HttpServer, IncomingMessage } from 'node:http';
import { dirname, join } from 'node:path';
import type { Duplex } from 'node:stream';
import { Hono } from 'hono';
import { WebSocketServer } from 'ws';
import { createConfig, type ConfigOverrides, type WisleCloudConfig } from './config.js';
import {
  createDatabaseFromConfig,
  initializeDatabaseFromConfig,
  type AnyDatabaseHandle,
  type PgPoolLike,
  type SqliteDb,
} from './db/index.js';
import { SpaceDriveService } from './modules/account-sync/drive-service.js';
import { AccountProfileSyncService } from './modules/account-sync/profile-service.js';
import { createAccountSyncRoutes } from './modules/account-sync/routes.js';
import { AccountE2eeVaultService } from './modules/account-sync/vault-service.js';
import { assertNoTokenInQuery, createRequireAuthMiddleware } from './modules/auth/middleware.js';
import { DataPlaneTokenService } from './modules/auth/data-plane-token.js';
import { AdminAuditService } from './modules/admin/audit.js';
import { createRequireAdminMiddleware } from './modules/admin/auth.js';
import { AdminQueryService } from './modules/admin/queries.js';
import { createAdminRoutes, createPublicSiteRoutes } from './modules/admin/routes.js';
import { SiteConfigService } from './modules/admin/site-config.js';
import { ExternalOAuthService } from './modules/auth/external-oauth.js';
import { createAuthRoutes, createBrowserAuthRoutes } from './modules/auth/routes.js';
import { AuthService, type GithubCodeExchanger } from './modules/auth/service.js';
import { createBillingRoutes } from './modules/billing/routes.js';
import { BillingService } from './modules/billing/service.js';
import { SubscriptionService } from './modules/billing/subscription-service.js';
import { createCreditsRoutes } from './modules/credits/routes.js';
import { CreditsService } from './modules/credits/service.js';
import { FailoverAndImGatewayService } from './modules/bots/failover-gateway.js';
import { BotPlacementService } from './modules/bots/placement-service.js';
import { createBotRoutes } from './modules/bots/routes.js';
import { BotWakeScheduler } from './modules/bots/wake-scheduler.js';
import {
  createMcpOAuthRoutes,
  McpOAuthService,
  type McpOAuthCodeExchanger,
} from './modules/credentials/mcp-oauth.js';
import { createCredentialRoutes } from './modules/credentials/routes.js';
import { createRunnerCredentialRoutes } from './modules/credentials/runner-routes.js';
import { createDeviceAgentRunnerRoutes } from './modules/devices/device-agent-routes.js';
import { DeviceAgentService } from './modules/devices/device-agent-service.js';
import {
  CredentialsService,
  type UpstreamCredentialRevoker,
  type UpstreamOAuthRefresher,
} from './modules/credentials/service.js';
import type { DeviceTunnelRegistryOptions } from './modules/devices/registry.js';
import { createModelRoutes } from './modules/models/routes.js';
import { ModelRelay } from './modules/models/relay.js';
import { createDeviceRoutes } from './modules/devices/routes.js';
import { DevicesService } from './modules/devices/service.js';
import {
  createFederationWellKnownRoutes,
  createLinkedServersRoutes,
} from './modules/federation/routes.js';
import { FederationService } from './modules/federation/service.js';
import { createIdentityRoutes, IdentityService } from './modules/identity/service.js';
import { createCloudShareRoutes } from './modules/live-share/cloud-share-routes.js';
import { createLiveShareService, type LiveShareService } from './modules/live-share/service.js';
import {
  MobileGatewayService,
  type CloudGitExecutor,
  type SpaceUpstreamBridge,
} from './modules/mobile-gateway/gateway.js';
import { createMobileStaticRoutes } from './modules/mobile-gateway/static-spa.js';
import {
  CloudMetricsRegistry,
  createObservabilityHandlers,
} from './modules/observability/metrics.js';
import { ConfirmationService } from './modules/runtime/confirmation-service.js';
import { BundleService } from './modules/runtime/bundle-service.js';
import { HandoffService } from './modules/runtime/handoff-service.js';
import {
  createHandoffPackRoutes,
  createRuntimeRoutes,
  createSpaceProxyRoutes,
  createWorkerStopRoutes,
  createWorkspaceLocationRoutes,
} from './modules/runtime/routes.js';
import { WorkspaceLocationService } from './modules/runtime/workspace-location-service.js';
import {
  SpaceRuntimeService,
  type DockerSandboxDriverOptions,
  type ExecutionMode,
  type SandboxDriver,
} from './modules/runtime/sandbox-driver.js';
import type { RunnerSpawnFactory } from './modules/runtime/self-hosted-runner.js';
import { SpaceSessionService } from './modules/runtime/session-service.js';
import { SpaceWsProxyService, assertNoPathTraversal } from './modules/runtime/space-proxy.js';
import { createSiteStaticRoutes } from './modules/site/static.js';
import { createDefaultLandingRoutes } from './modules/site/default-landing.js';
import { createSwitchRoutes } from './modules/switches/routes.js';
import { ExecutionSwitchService } from './modules/switches/service.js';
import { AppError } from './shared/errors.js';
import { errorJson, getRequestId, okJson, type AppEnv } from './shared/http.js';
import type { OutboundHttpPolicy } from './shared/outbound-http.js';
import {
  FixedWindowRateLimiter,
  warnIfProxyTrustMisconfiguredOnStartup,
} from './shared/rate-limit.js';

export interface CreateAppOptions {
  config?: ConfigOverrides;
  dbHandle?: AnyDatabaseHandle;
  pgPool?: PgPoolLike;
  oauthRefresher?: UpstreamOAuthRefresher;
  upstreamRevoker?: UpstreamCredentialRevoker;
  githubExchanger?: GithubCodeExchanger;
  externalOAuthFetch?: typeof fetch;
  mcpOAuthCodeExchanger?: McpOAuthCodeExchanger;
  outboundPolicy?: Partial<OutboundHttpPolicy>;
  cloudGitExecutor?: CloudGitExecutor;
  runnerSpawnFactory?: RunnerSpawnFactory;
  dockerDriverOptions?: DockerSandboxDriverOptions;
  customDrivers?: Partial<Record<ExecutionMode, SandboxDriver>>;
  spaceUpstreamBridge?: SpaceUpstreamBridge;
  deviceHeartbeat?: DeviceTunnelRegistryOptions;
  now?: () => number;
}

export interface WisleCloudAppContext {
  app: Hono<AppEnv>;
  config: WisleCloudConfig;
  dbHandle: AnyDatabaseHandle;
  services: {
    identity: IdentityService;
    auth: AuthService;
    dataPlaneTokens: DataPlaneTokenService;
    externalOAuth: ExternalOAuthService;
    billing: BillingService;
    subscription: SubscriptionService;
    credits: CreditsService;
    credentials: CredentialsService;
    mcpOAuth: McpOAuthService;
    devices: DevicesService;
    liveShare: LiveShareService;
    accountProfileSync: AccountProfileSyncService;
    spaceDrive: SpaceDriveService;
    accountE2eeVault: AccountE2eeVaultService;
    workspaceLocation: WorkspaceLocationService;
    runtime: SpaceRuntimeService;
    handoff: HandoffService;
    bundle: BundleService;
    confirmation: ConfirmationService;
    session: SpaceSessionService;
    botPlacements: BotPlacementService;
    botWakeScheduler: BotWakeScheduler;
    failoverGateway: FailoverAndImGatewayService;
    switches: ExecutionSwitchService;
    mobileGateway: MobileGatewayService;
    spaceWsProxy: SpaceWsProxyService;
    metrics: CloudMetricsRegistry;
    adminAudit: AdminAuditService;
    siteConfig: SiteConfigService;
    adminQueries: AdminQueryService;
    federation: FederationService;
    rateLimiter: FixedWindowRateLimiter;
    deviceAgent: DeviceAgentService;
  };
  attachWebSockets(server: HttpServer): { close(): Promise<void> };
  close(): Promise<void>;
}

function createPgLegacyServiceProxy(): SqliteDb {
  const fail = () => {
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 501,
      message:
        'PostgreSQL runtime requires async queries; synchronous SQLite service method cannot execute against PgDb',
    });
  };
  return new Proxy(
    {},
    {
      get(_target, prop) {
        if (prop === 'then') return undefined;
        return fail;
      },
    },
  ) as unknown as SqliteDb;
}

export function createWisleCloudApp(options: CreateAppOptions = {}): WisleCloudAppContext {
  const config = createConfig(options.config);
  const dbHandle =
    options.dbHandle ?? createDatabaseFromConfig(config, { pgPool: options.pgPool });
  const serviceDb: SqliteDb =
    dbHandle.dialect === 'sqlite' ? dbHandle.db : createPgLegacyServiceProxy();

  const rateLimiter = new FixedWindowRateLimiter({
    enabled: config.rateLimitEnabled,
    maxEntries: config.rateLimitMaxEntries,
    now: options.now,
  });
  warnIfProxyTrustMisconfiguredOnStartup(config);

  const identity = new IdentityService(serviceDb);
  const auth = new AuthService(config, serviceDb, identity, options.githubExchanger, {
    rateLimiter,
  });
  const dataPlaneTokens = new DataPlaneTokenService(config, serviceDb, identity, {
    now: options.now,
  });
  const federation = new FederationService(config, serviceDb, identity, {
    now: options.now,
  });
  const externalOAuth = new ExternalOAuthService(config, serviceDb, identity, auth, {
    fetchImpl: options.externalOAuthFetch,
    federationBridge: federation,
  });
  const billing = new BillingService(config, serviceDb, identity);
  const subscription = new SubscriptionService(config, serviceDb, identity, billing, {
    now: options.now,
  });
  const credits = new CreditsService(config, serviceDb, identity, subscription, {
    now: options.now,
  });
  billing.setSubscriptionService(subscription);
  identity.setSubscriptionContext(subscription, config);
  const credentials = new CredentialsService(config, serviceDb, identity, {
    oauthRefresher: options.oauthRefresher,
    upstreamRevoker: options.upstreamRevoker,
    subscriptionService: subscription,
    outboundPolicy: options.outboundPolicy,
  });
  const mcpOAuth = new McpOAuthService(
    config,
    serviceDb,
    identity,
    credentials,
    options.mcpOAuthCodeExchanger,
    { outboundPolicy: options.outboundPolicy },
  );
  const devices = new DevicesService(config, serviceDb, identity, {
    registryOptions: options.deviceHeartbeat,
  });
  const liveShare = createLiveShareService({
    devicesService: devices,
    now: options.now,
  });
  devices.setLiveShare(liveShare);
  const deviceAgent = new DeviceAgentService({ devicesService: devices, liveShare, now: options.now });
  const resolveVerifiedAccountHubSpaceId = (uid: string) =>
    identity.resolveVerifiedAccountHubSpaceId(uid);
  const accountProfileSync = new AccountProfileSyncService(serviceDb, {
    resolveVerifiedAccountHubSpaceId,
    now: options.now,
  });
  const spaceDrive = new SpaceDriveService(config, serviceDb, {
    resolveVerifiedAccountHubSpaceId,
    now: options.now,
  });
  const accountE2eeVault = new AccountE2eeVaultService(serviceDb, {
    resolveVerifiedAccountHubSpaceId,
    now: options.now,
  });
  const workspaceLocationService = new WorkspaceLocationService(serviceDb, identity, {
    now: options.now,
  });
  const runnerTokenProvider =
    options.dockerDriverOptions?.runnerTokenProvider ??
    (options.dockerDriverOptions?.healthProbe && !options.dockerDriverOptions?.fetchImpl
      ? undefined
      : {
          mintToken: async (input: {
            executionOwnerId: string;
            spaceId: string;
            runnerId: string;
          }) => {
            const issued = await auth.mintRunnerAccessToken({
              userId: input.executionOwnerId,
              spaceId: input.spaceId,
            });
            return { token: issued.token, sessionId: issued.sessionId };
          },
          isTokenUsable: (input: {
            sessionId: string;
            executionOwnerId: string;
            spaceId: string;
            minRemainingMs: number;
          }) => auth.isRunnerSessionUsable(input),
          revokeSpaceTokens: (spaceId: string, keepSessionId?: string) => {
            auth.revokeSpaceRunnerSessions(spaceId, keepSessionId);
          },
        });
  const runtime = new SpaceRuntimeService(
    config,
    serviceDb,
    identity,
    options.customDrivers,
    {
      runnerSpawnFactory: options.runnerSpawnFactory,
      dockerDriverOptions: options.now
        ? { ...options.dockerDriverOptions, now: options.dockerDriverOptions?.now ?? options.now }
        : options.dockerDriverOptions,
      runnerTokenProvider,
      subscriptionService: subscription,
    },
  );
  subscription.setActiveSandboxesCounter((ownerUserId) =>
    runtime.countActiveCloudSandboxesForOwner(ownerUserId),
  );
  const handoff = new HandoffService(config, serviceDb, identity, {
    subscriptionService: subscription,
  });
  if (dbHandle.dialect === 'sqlite') {
    handoff.startSweepTimer();
  }
  const confirmation = new ConfirmationService(serviceDb, identity, { now: options.now });
  devices.setStandingGrantVerifier((input) => {
    confirmation.verifyStandingGrant(input.actorUserId, input.spaceId, input.grantId, {
      deviceId: input.deviceId,
      logicalRepoKey: input.logicalRepoKey,
      toolName: input.toolName,
      requiredTier: input.requiredTier,
      path: input.path,
      command: input.command,
      requireDeviceBinding: true,
    });
  });
  const session = new SpaceSessionService(serviceDb, identity, billing, {
    config,
    subscriptionService: subscription,
  });
  const bundle = new BundleService(config, serviceDb, identity, session, billing, {
    subscriptionService: subscription,
  });
  const botPlacements = new BotPlacementService(serviceDb, identity, {
    now: options.now,
    cloudSandboxEnabled: config.cloudSandboxEnabled,
  });
  confirmation.setBotPlacements(botPlacements);
  const botWakeScheduler = new BotWakeScheduler(
    config,
    serviceDb,
    identity,
    runtime,
    botPlacements,
    { now: options.now },
  );
  const failoverGateway = new FailoverAndImGatewayService(
    serviceDb,
    identity,
    runtime,
    botPlacements,
    { now: options.now },
  );
  const switches = new ExecutionSwitchService(
    config,
    serviceDb,
    identity,
    runtime,
    session,
    bundle,
    botPlacements,
    { now: options.now },
  );
  const spaceWsProxy = new SpaceWsProxyService({
    authService: auth,
    identityService: identity,
    runtimeService: runtime,
    sessionService: session,
    bundleService: bundle,
    liveShare,
    resolveVerifiedAccountHubSpaceId,
    config,
    dataPlaneTokens,
  });
  const metrics = new CloudMetricsRegistry();
  const outcomeJournalDir =
    dbHandle.dialect === 'sqlite' && config.sqlitePath !== ':memory:'
      ? join(dirname(config.sqlitePath), '.wisle-admin-op-journal')
      : undefined;
  const adminAudit = new AdminAuditService(serviceDb, options.now, { outcomeJournalDir });
  if (dbHandle.dialect === 'sqlite') {
    try {
      adminAudit.reconcilePendingOperations();
    } catch {
      // Best-effort startup recovery of interrupted admin external operations
    }
  }
  const siteConfig = new SiteConfigService(serviceDb, options.now);
  const adminQueries = new AdminQueryService({
    config,
    db: serviceDb,
    identity,
    billing,
    subscription,
    devices,
    runtime,
    metrics,
  });
  const requireAdmin = createRequireAdminMiddleware({
    config,
    authService: auth,
    identityService: identity,
    rateLimiter,
  });
  const { handleReadyz, handleMetrics } = createObservabilityHandlers({
    config,
    dbHandle,
    metrics,
    sources: {
      serverId: config.serverId,
      getActiveTunnelDevices: () => devices.registry.getActiveDeviceCount(),
      getRunningSandboxes: () => runtime.getRunningSandboxCounts(),
    },
  });

  // Wire cloud ConfirmationProvider events directly into Space Mux stream.
  confirmation.setHooks({
    onAsked: (item) => {
      session.emitMuxPayload(item.spaceId, {
        type: 'approval/requested',
        sessionId: item.sessionId,
        approvalId: item.approvalId,
        toolName: item.toolName,
        reason: item.reason,
      });
    },
    onResolved: (item) => {
      session.emitMuxPayload(item.spaceId, {
        type: 'approval/resolved',
        sessionId: item.sessionId,
        approvalId: item.approvalId,
        outcome: item.status,
      });
    },
    onStandingGrantRevoked: (event) => {
      devices.registry.broadcastStandingGrantRevoked(event);
    },
  });

  const mobileGateway = new MobileGatewayService({
    config,
    authService: auth,
    identityService: identity,
    credentialsService: credentials,
    devicesService: devices,
    runtimeService: runtime,
    confirmationService: confirmation,
    sessionService: session,
    botPlacements,
    liveShare,
    resolveVerifiedAccountHubSpaceId,
    listOwnerDevices: (uid, sp) =>
      (sp ? devices.listDevices(uid, sp) : devices.listAllUserDevices(uid)) as any,
    cloudGitExecutor: options.cloudGitExecutor,
    upstreamBridge: options.spaceUpstreamBridge,
  });

  const broadcastUserProfileUpdated = (user: {
    id: string;
    username: string;
    email: string;
    displayName: string;
    avatarUrl: string | null;
    authProvider: string;
    hasPassword: boolean;
    createdAtMs: number;
    updatedAtMs: number;
  }) => {
    const frame = {
      type: 'account.profile_updated',
      userId: user.id,
      updatedAtMs: user.updatedAtMs,
      user,
    };
    devices.registry.broadcastToUser(user.id, frame);
    mobileGateway.broadcastToUser(user.id, frame);
  };

  const broadcastSubscriptionUpdated = (event: { userId: string; updatedAtMs: number }) => {
    const frame = {
      type: 'account.subscription_updated',
      userId: event.userId,
      updatedAtMs: event.updatedAtMs,
    };
    devices.registry.broadcastToUser(event.userId, frame);
    mobileGateway.broadcastToUser(event.userId, frame);
  };

  devices.setEventBroadcaster(mobileGateway);

  credentials.setOnCredentialRevoked((event) => {
    if (event.ownerUserId) {
      devices.broadcastCredentialRevoked(event.ownerUserId, event);
    }
  });

  let stopWakeLoop: (() => void) | null = null;
  let creditExpiryTimer: NodeJS.Timeout | null = null;
  let authGcTimer: NodeJS.Timeout | null = null;
  if (dbHandle.dialect === 'sqlite') {
    stopWakeLoop = botWakeScheduler.startBackgroundLoop(config.wakeSchedulerIntervalMs);
    creditExpiryTimer = setInterval(() => {
      try {
        credits.sweepExpiredHolds(options.now?.() ?? Date.now());
      } catch (error) {
        console.error('Credit hold expiry sweep failed', error);
      }
    }, 30_000);
    creditExpiryTimer.unref();
    if (config.authGcIntervalMs > 0) {
      authGcTimer = setInterval(() => {
        try {
          const nowMs = options.now ? options.now() : Date.now();
          auth.pruneExpiredRecords(nowMs);
          identity.pruneExpiredInvitations(nowMs);
          dataPlaneTokens.pruneExpiredJtis(nowMs);
        } catch {
          // Isolate periodic GC errors so background timer never crashes the process
        }
      }, config.authGcIntervalMs);
      authGcTimer.unref();
    }
  }

  const requireAuth = createRequireAuthMiddleware(auth, { identityService: identity });
  const requireRunnerAuth = createRequireAuthMiddleware(auth, {
    requireRunnerOnly: true,
    identityService: identity,
  });
  const app = new Hono<AppEnv>();

  app.use('*', metrics.createHttpMiddleware());
  app.use('*', async (c, next) => {
    getRequestId(c);
    const rawIncomingUrl = c.env?.incoming?.url;
    if (
      rawIncomingUrl &&
      (rawIncomingUrl.startsWith('/spaces/') || rawIncomingUrl.startsWith('/api/v1/spaces/'))
    ) {
      assertNoPathTraversal(rawIncomingUrl);
    }
    const pathname = new URL(c.req.url).pathname;
    if (pathname.startsWith('/api/') || pathname.startsWith('/spaces/')) {
      assertNoTokenInQuery(c.req.url);
    }
    await next();
  });

  app.onError((err, c) => errorJson(c, err));
  app.notFound((c) => {
    const pathname = new URL(c.req.url).pathname;
    if (pathname === '/api' || pathname.startsWith('/api/')) {
      return errorJson(
        c,
        new AppError({
          code: 'VALIDATION_ERROR',
          status: 404,
          message: `Route ${c.req.method} ${pathname} not found`,
        }),
      );
    }
    return c.text('404 Not Found', 404);
  });

  app.get('/healthz', (c) => c.json({ ok: true, serverId: config.serverId }));
  app.get('/readyz', handleReadyz);
  app.get('/metrics', handleMetrics);

  // Built-in self-hosted OAuth2 PKCE authorize page + Space HTTP reverse proxy + optional Mobile SPA
  app.route('/', createBrowserAuthRoutes(auth, externalOAuth, config, { rateLimiter }));
  if (config.mobileWebDistDir && existsSync(config.mobileWebDistDir)) {
    app.route('/', createMobileStaticRoutes(config.mobileWebDistDir));
  }
  app.route(
    '/spaces',
    createSpaceProxyRoutes({
      runtimeService: runtime,
      identityService: identity,
      sessionService: session,
      bundleService: bundle,
      botPlacements,
      liveShare,
      resolveVerifiedAccountHubSpaceId,
      config,
      dataPlaneTokens,
      requireAuth,
      maxProxyBodyBytes: config.maxProxyBodyBytes,
    }),
  );

  const v1 = new Hono<AppEnv>();
  v1.get('/capabilities', (c) => {
    const features = cloudFeatures();
    return okJson(c, {
      protocolVersion: '2.0',
      serverId: config.serverId,
      serverMode: config.serverMode,
      minClientVersion: config.minClientVersion,
      isolationClass:
        config.defaultExecutionMode === 'cloud_sandbox' ? 'docker' : 'process',
      features,
      supportedFeatures: Object.entries(features).filter(([, on]) => on).map(([key]) => key),
      sessionReadMode: 'legacyFollow',
      defaultModels: config.defaultModels,
    });
  });
  v1.route(
    '/',
    createAuthRoutes(auth, identity, requireAuth, externalOAuth, config, {
      onUserProfileUpdated: broadcastUserProfileUpdated,
      rateLimiter,
    }),
  );
  v1.route('/site', createPublicSiteRoutes(siteConfig));
  v1.route(
    '/credits',
    createCreditsRoutes({
      creditsService: credits,
      requireAuth,
    }),
  );
  v1.route(
    '/billing',
    createBillingRoutes(billing, requireAuth, {
      subscriptionService: subscription,
      config,
      authService: auth,
      identityService: identity,
      requireAdmin,
      rateLimiter,
      onAdminAuditInTx: (tx, entry) => {
        adminAudit.recordInTx(tx, entry);
      },
      onSubscriptionUpdated: broadcastSubscriptionUpdated,
    }),
  );
  v1.route(
    '/admin',
    createAdminRoutes({
      config,
      requireAdmin,
      queries: adminQueries,
      audit: adminAudit,
      siteConfig,
      billing,
      subscription,
      devices,
      runtime,
      onSubscriptionUpdated: broadcastSubscriptionUpdated,
    }),
  );
  if (dbHandle.dialect === 'sqlite') {
    const db = dbHandle.rawSqlite;
    devices.modelRelay = new ModelRelay(devices.registry, config, options.now);
    v1.route('/spaces', createModelRoutes(db, config.credentialsMasterKey, identity, requireAuth, devices.modelRelay));
  }
  v1.route('/spaces', createIdentityRoutes(identity, requireAuth, subscription));
  v1.route(
    '/spaces',
    createAccountSyncRoutes({
      profileService: accountProfileSync,
      driveService: spaceDrive,
      vaultService: accountE2eeVault,
      requireAuth,
    }),
  );
  v1.route(
    '/spaces',
    createCloudShareRoutes({
      devicesService: devices,
      requireAuth,
    }),
  );
  const { credentialsRouter, modelRoutesRouter } = createCredentialRoutes(credentials, requireAuth);
  v1.route('/credentials', credentialsRouter);
  v1.route('/model-routes', modelRoutesRouter);
  v1.route('/runner', createRunnerCredentialRoutes(credentials, requireRunnerAuth));
  v1.route('/runner', createDeviceAgentRunnerRoutes({ deviceAgent, requireAuth: requireRunnerAuth }));
  v1.route('/mcp-oauth', createMcpOAuthRoutes(mcpOAuth, requireAuth, config));
  v1.route('/devices', createDeviceRoutes(devices, requireAuth));
  v1.route('/linked-servers', createLinkedServersRoutes(federation, requireAuth, config));
  v1.route(
    '/handoffs',
    createHandoffPackRoutes({
      handoffService: handoff,
      maxHandoffPackBytes: config.maxHandoffPackBytes,
      requireAuth,
    }),
  );
  v1.route(
    '/spaces',
    createSwitchRoutes({
      switchService: switches,
      requireAuth,
    }),
  );
  v1.route(
    '/spaces',
    createBotRoutes({
      botPlacements,
      wakeScheduler: botWakeScheduler,
      failoverGateway,
      requireAuth,
    }),
  );
  v1.route(
    '/spaces',
    createRuntimeRoutes({
      switchService: switches,
      runtimeService: runtime,
      handoffService: handoff,
      confirmationService: confirmation,
      sessionService: session,
      bundleService: bundle,
      billingService: billing,
      subscriptionService: subscription,
      botPlacements,
      workspaceLocationService,
      identityService: identity,
      dataPlaneTokens,
      db: serviceDb,
      now: options.now,
      config,
      maxBundleBytes: config.maxBundleBytes,
      requireAuth,
    }),
  );
  v1.route(
    '/workspaces',
    createWorkspaceLocationRoutes({
      workspaceLocationService,
      requireAuth,
    }),
  );
  v1.route(
    '/workers',
    createWorkerStopRoutes({
      runtimeService: runtime,
      sessionService: session,
      identityService: identity,
      db: serviceDb,
      config,
      requireAuth,
    }),
  );

  app.route('/api/v1', v1);
  app.route(
    '/',
    createFederationWellKnownRoutes(federation, auth, config, externalOAuth, { rateLimiter }),
  );
  if (config.siteDir && existsSync(config.siteDir)) {
    app.route('/', createSiteStaticRoutes(config.siteDir));
  } else {
    app.route('/', createDefaultLandingRoutes(config));
  }

  const attachWebSockets = (httpServer: HttpServer) => {
    const createManagedWebSocketServer = (
      serverName: 'device_tunnel' | 'mobile_gateway' | 'space_mux',
      opts: {
        maxPayload: number;
        handleProtocols?: (protocols: Set<string>, request: IncomingMessage) => string | false;
      },
    ): WebSocketServer => {
      const wss = new WebSocketServer({
        noServer: true,
        maxPayload: opts.maxPayload,
        ...(opts.handleProtocols ? { handleProtocols: opts.handleProtocols } : {}),
      });
      wss.on('error', (err) => {
        console.error(
          JSON.stringify({
            level: 'error',
            event: 'ws_server_error',
            server: serverName,
            error:
              err instanceof Error
                ? { name: err.name, message: err.message }
                : String(err),
          }),
        );
      });
      return wss;
    };

    const selectWisleProtocol = (protocols: Set<string>): string | false => {
      if (protocols.has('wisle.v2')) return 'wisle.v2';
      if (protocols.has('wisle.v1')) return 'wisle.v1';
      return false;
    };

    const deviceWss = createManagedWebSocketServer('device_tunnel', {
      maxPayload: config.wsRelayMaxPayloadBytes,
    });
    const mobileWss = createManagedWebSocketServer('mobile_gateway', {
      maxPayload: config.wsRelayMaxPayloadBytes,
      handleProtocols: selectWisleProtocol,
    });
    const spaceMuxWss = createManagedWebSocketServer('space_mux', {
      maxPayload: config.maxProxyBodyBytes,
      handleProtocols: selectWisleProtocol,
    });

    deviceWss.on('connection', (socket, req) => {
      devices.handleTunnelConnection(socket, req);
    });

    mobileWss.on('connection', (socket, req) => {
      mobileGateway.handleConnection(socket, req);
    });

    const rejectUpgrade = (socket: Duplex, statusLine: string) => {
      try {
        if (!socket.destroyed && socket.writable) {
          socket.write(`HTTP/1.1 ${statusLine}\r\nConnection: close\r\n\r\n`);
        }
      } catch {
        // Ignore secondary write errors on closing/broken sockets
      } finally {
        if (!socket.destroyed) {
          socket.destroy();
        }
      }
    };

    const onUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
      try {
        let url: URL;
        try {
          url = new URL(req.url || '/', 'http://localhost');
        } catch {
          rejectUpgrade(socket, '400 Bad Request');
          return;
        }
        if (url.pathname === '/api/v1/devices/tunnel') {
          deviceWss.handleUpgrade(req, socket, head, (ws) => {
            deviceWss.emit('connection', ws, req);
          });
          return;
        }
        if (url.pathname === '/mobile/v2/ws') {
          mobileWss.handleUpgrade(req, socket, head, (ws) => {
            mobileWss.emit('connection', ws, req);
          });
          return;
        }
        const spaceMuxMatch = /^\/spaces\/([^/]+)\/api\/remote\.mux$/.exec(url.pathname);
        if (spaceMuxMatch) {
          let spaceId: string;
          try {
            spaceId = decodeURIComponent(spaceMuxMatch[1]!);
          } catch {
            rejectUpgrade(socket, '400 Bad Request');
            return;
          }
          spaceMuxWss.handleUpgrade(req, socket, head, (ws) => {
            void spaceWsProxy.handleMuxConnection(ws, req, spaceId);
          });
          return;
        }
        rejectUpgrade(socket, '404 Not Found');
      } catch (err) {
        console.error(
          JSON.stringify({
            level: 'error',
            event: 'ws_upgrade_error',
            url: req.url ?? '',
            error:
              err instanceof Error
                ? { name: err.name, message: err.message, stack: err.stack }
                : String(err),
          }),
        );
        rejectUpgrade(socket, '500 Internal Server Error');
      }
    };

    httpServer.on('upgrade', onUpgrade);

    return {
      async close() {
        httpServer.off('upgrade', onUpgrade);
        devices.registry.closeAll();
        mobileGateway.closeAll();
        spaceWsProxy.closeAll();
        await Promise.all([
          new Promise<void>((resolve) => deviceWss.close(() => resolve())),
          new Promise<void>((resolve) => mobileWss.close(() => resolve())),
          new Promise<void>((resolve) => spaceMuxWss.close(() => resolve())),
        ]);
      },
    };
  };

  return {
    app,
    config,
    dbHandle,
    services: {
      identity,
      auth,
      dataPlaneTokens,
      externalOAuth,
      billing,
      subscription,
      credits,
      credentials,
      mcpOAuth,
      devices,
      liveShare,
      deviceAgent,
      accountProfileSync,
      spaceDrive,
      accountE2eeVault,
      workspaceLocation: workspaceLocationService,
      runtime,
      handoff,
      bundle,
      confirmation,
      session,
      botPlacements,
      botWakeScheduler,
      failoverGateway,
      switches,
      mobileGateway,
      spaceWsProxy,
      metrics,
      adminAudit,
      siteConfig,
      adminQueries,
      federation,
      rateLimiter,
    },
    attachWebSockets,
    async close() {
      if (stopWakeLoop) {
        stopWakeLoop();
        stopWakeLoop = null;
      }
      if (creditExpiryTimer) clearInterval(creditExpiryTimer);
      if (authGcTimer) {
        clearInterval(authGcTimer);
        authGcTimer = null;
      }
      liveShare.close();
      devices.registry.closeAll();
      mobileGateway.closeAll();
      spaceWsProxy.closeAll();
      handoff.close();
      try {
        await runtime.closeAll();
      } finally {
        await dbHandle.close();
      }
    },
  };
}

/**
 * Asynchronous app initializer: ensures database migrations and connectivity
 * checks complete (including PostgreSQL DDL migrations) before assembling routes.
 */
export async function createWisleCloudAppAsync(
  options: CreateAppOptions = {},
): Promise<WisleCloudAppContext> {
  if (options.dbHandle) {
    return createWisleCloudApp(options);
  }
  const config = createConfig(options.config);
  const dbHandle = await initializeDatabaseFromConfig(config, { pgPool: options.pgPool });
  try {
    return createWisleCloudApp({
      ...options,
      config: options.config,
      dbHandle,
    });
  } catch (err) {
    await dbHandle.close().catch(() => {});
    throw err;
  }
}
