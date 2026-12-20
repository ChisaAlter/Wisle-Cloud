import { desc, eq } from 'drizzle-orm';
import type { DbDialect, ServerMode, WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  devices,
  externalIdentities,
  spaces,
  users,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type {
  BillingAccountStatus,
  BillingAccountView,
  BillingActorType,
  BillingLedgerEntryView,
  BillingLedgerKind,
  BillingService,
  UsageRecordKind,
  UsageRecordView,
} from '../billing/service.js';
import type { SubscriptionPlanId } from '../billing/plans.js';
import type {
  PendingSandboxSettlementRecord,
  RedemptionRecordView,
  SubscriptionService,
  SubscriptionSummaryView,
} from '../billing/subscription-service.js';
import type { AdminDeviceView, DevicesService, ServerDeviceStatus } from '../devices/service.js';
import type { IdentityService, SpaceSummary, UserSummary } from '../identity/service.js';
import { toUserSummary } from '../identity/service.js';
import type { CloudMetricsRegistry } from '../observability/metrics.js';
import type {
  AdminRuntimeView,
  ExecutionMode,
  RuntimeState,
  SandboxSessionEndedEvent,
  SpaceRuntimeService,
} from '../runtime/sandbox-driver.js';

export interface AdminOverviewSnapshot {
  usersTotal: number;
  spacesTotal: number;
  subscriptionsByTier: {
    free: number;
    pro: number;
    max: number;
    activePaid: number;
    expiredPaidRows: number;
  };
  runningSandboxes: {
    total: number;
    selfHostedProcess: number;
    cloudSandbox: number;
  };
  devicesTotal: number;
  onlineDevices: number;
  pendingWalCount: number;
  pendingWalDbCount: number;
  pendingWalInMemoryCount: number;
  server: {
    serverId: string;
    serverMode: ServerMode;
    dialect: DbDialect;
    billingEnabled: boolean;
    cloudSandboxEnabled: boolean;
    subscriptionEnforce: boolean;
    uptimeSec: number;
    totalHttpRequests: number;
    processMemoryBytes: {
      rss: number;
      heapTotal: number;
      heapUsed: number;
      external: number;
      arrayBuffers: number;
    };
  };
}

export interface AdminUserListItem {
  id: string;
  username: string;
  email: string;
  displayName: string;
  avatarUrl: string | null;
  authProvider: string;
  planId: SubscriptionPlanId;
  subscriptionStatus: string;
  includedComputeMinutes: number;
  usedComputeMinutes: number;
  balanceCents: number;
  currency: string;
  walletStatus: BillingAccountStatus;
  spacesCount: number;
  devicesCount: number;
  createdAtMs: number;
}

export interface AdminUserDetail {
  user: UserSummary;
  externalIdentities: Array<{
    id: string;
    providerId: string;
    email: string | null;
    emailVerified: boolean;
    createdAtMs: number;
  }>;
  spaces: SpaceSummary[];
  subscription: SubscriptionSummaryView;
  periods: Array<{
    id: string;
    planId: string;
    includedComputeMinutes: number;
    usedComputeMinutes: number;
    overageMinutes: number;
    overageBilledCents: number;
    periodStartMs: number;
    periodEndMs: number;
    archivedAtMs: number;
  }>;
  redemptions: RedemptionRecordView[];
  wallet: BillingAccountView;
  devices: AdminDeviceView[];
  runtimes: AdminRuntimeView[];
}

export interface AdminWalSnapshot {
  dbPending: PendingSandboxSettlementRecord[];
  inMemoryPending: SandboxSessionEndedEvent[];
  summary: {
    dbCount: number;
    inMemoryCount: number;
    failedCount: number;
    replayInProgress: boolean;
  };
}

export class AdminQueryService {
  constructor(
    private readonly deps: {
      config: WisleCloudConfig;
      db: SqliteDb;
      identity: IdentityService;
      billing: BillingService;
      subscription: SubscriptionService;
      devices: DevicesService;
      runtime: SpaceRuntimeService;
      metrics: CloudMetricsRegistry;
    },
  ) {}

  getOverview(): AdminOverviewSnapshot {
    const usersTotal = this.deps.db.select({ id: users.id }).from(users).all().length;
    const spacesTotal = this.deps.db.select({ id: spaces.id }).from(spaces).all().length;
    const devicesTotal = this.deps.db.select({ id: devices.id }).from(devices).all().length;
    const subscriptionsByTier = this.deps.subscription.getSubscriptionOverviewCounts();
    const runningSandboxes = this.deps.runtime.getRunningSandboxCounts();
    const onlineDevices = this.deps.devices.registry.getActiveDeviceCount();
    const dbPending = this.deps.subscription.listPendingSettlements();
    const inMemPending = this.deps.runtime.listInMemoryPendingSettlements();
    const mem = process.memoryUsage();

    return {
      usersTotal,
      spacesTotal,
      subscriptionsByTier,
      runningSandboxes,
      devicesTotal,
      onlineDevices,
      pendingWalCount: dbPending.length + inMemPending.length,
      pendingWalDbCount: dbPending.length,
      pendingWalInMemoryCount: inMemPending.length,
      server: {
        serverId: this.deps.config.serverId,
        serverMode: this.deps.config.serverMode,
        dialect: this.deps.config.dbDialect,
        billingEnabled: this.deps.config.billingEnabled,
        cloudSandboxEnabled: this.deps.config.cloudSandboxEnabled,
        subscriptionEnforce: this.deps.config.subscriptionEnforce,
        uptimeSec: this.deps.metrics.getUptimeSec(),
        totalHttpRequests: this.deps.metrics.getTotalHttpRequests(),
        processMemoryBytes: {
          rss: mem.rss,
          heapTotal: mem.heapTotal,
          heapUsed: mem.heapUsed,
          external: mem.external,
          arrayBuffers: mem.arrayBuffers,
        },
      },
    };
  }

  listUsers(
    opts: {
      q?: string;
      planId?: SubscriptionPlanId;
      walletStatus?: BillingAccountStatus;
      limit?: number;
      offset?: number;
    } = {},
  ): {
    items: AdminUserListItem[];
    total: number;
    limit: number;
    offset: number;
  } {
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));
    const offset = Math.max(0, opts.offset ?? 0);
    const search = opts.q?.trim().toLowerCase() ?? '';

    const allUsers = this.deps.db
      .select()
      .from(users)
      .orderBy(desc(users.createdAtMs))
      .all();

    const spaceCounts = new Map<string, number>();
    for (const sp of this.deps.db.select({ ownerUserId: spaces.ownerUserId }).from(spaces).all()) {
      spaceCounts.set(sp.ownerUserId, (spaceCounts.get(sp.ownerUserId) ?? 0) + 1);
    }

    const deviceCounts = new Map<string, number>();
    for (const dev of this.deps.db.select({ ownerUserId: devices.ownerUserId }).from(devices).all()) {
      deviceCounts.set(dev.ownerUserId, (deviceCounts.get(dev.ownerUserId) ?? 0) + 1);
    }

    const matched: AdminUserListItem[] = [];
    for (const row of allUsers) {
      if (search) {
        const hit =
          row.id.toLowerCase().includes(search) ||
          row.username.toLowerCase().includes(search) ||
          row.email.toLowerCase().includes(search) ||
          row.displayName.toLowerCase().includes(search);
        if (!hit) continue;
      }

      const sub = this.deps.subscription.projectSubscriptionSnapshot(row.id);
      if (opts.planId && sub.planId !== opts.planId) continue;

      const wallet = this.deps.billing.getAccountSnapshot(row.id);
      if (opts.walletStatus && wallet.status !== opts.walletStatus) continue;

      matched.push({
        id: row.id,
        username: row.username,
        email: row.email,
        displayName: row.displayName,
        avatarUrl: row.avatarUrl ?? null,
        authProvider: row.authProvider,
        planId: sub.planId,
        subscriptionStatus: sub.status,
        includedComputeMinutes: sub.includedComputeMinutes,
        usedComputeMinutes: sub.usedComputeMinutes,
        balanceCents: wallet.balanceCents,
        currency: wallet.currency,
        walletStatus: wallet.status,
        spacesCount: spaceCounts.get(row.id) ?? 0,
        devicesCount: deviceCounts.get(row.id) ?? 0,
        createdAtMs: row.createdAtMs,
      });
    }

    return {
      items: matched.slice(offset, offset + limit),
      total: matched.length,
      limit,
      offset,
    };
  }

  async getUserDetail(userId: string): Promise<AdminUserDetail> {
    const user = this.deps.identity.getUserById(userId.trim());
    if (!user) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `User ${userId} not found`,
      });
    }

    const extRows = this.deps.db
      .select()
      .from(externalIdentities)
      .where(eq(externalIdentities.userId, user.id))
      .all()
      .map((row) => ({
        id: row.id,
        providerId: row.providerId,
        email: row.email ?? null,
        emailVerified: Boolean(row.emailVerified),
        createdAtMs: row.createdAtMs,
      }));

    const userSpaces = this.deps.identity.listUserSpaces(user.id, { readOnly: true });
    const spaceIds = new Set(userSpaces.map((s) => s.id));
    const subscription = this.deps.subscription.projectSubscriptionSnapshot(user.id);
    const { periods, redemptions } = this.deps.subscription.listUserSubscriptionHistory(user.id);
    const wallet = this.deps.billing.getAccountSnapshot(user.id);
    const devicesRes = this.deps.devices.adminListDevices({
      ownerUserId: user.id,
      limit: 200,
    });
    const allRuntimes = await this.deps.runtime.listAllRuntimes();
    const runtimes = allRuntimes.items.filter(
      (rt) => rt.executionOwnerId === user.id || spaceIds.has(rt.spaceId),
    );

    return {
      user: toUserSummary(user),
      externalIdentities: extRows,
      spaces: userSpaces,
      subscription,
      periods,
      redemptions,
      wallet,
      devices: devicesRes.items,
      runtimes,
    };
  }

  listBillingLedger(opts: {
    ownerUserId?: string;
    spaceId?: string;
    kind?: BillingLedgerKind;
    actorType?: BillingActorType;
    q?: string;
    limit?: number;
    offset?: number;
  }): {
    items: BillingLedgerEntryView[];
    total: number;
    limit: number;
    offset: number;
  } {
    return this.deps.billing.adminListLedger(opts);
  }

  listUsageRecords(opts: {
    ownerUserId?: string;
    spaceId?: string;
    kind?: UsageRecordKind;
    actorType?: BillingActorType;
    q?: string;
    limit?: number;
    offset?: number;
  }): {
    items: UsageRecordView[];
    total: number;
    limit: number;
    offset: number;
  } {
    return this.deps.billing.adminListUsageRecords(opts);
  }

  async listSandboxes(opts?: {
    state?: RuntimeState;
    mode?: ExecutionMode;
    q?: string;
    includeOrphans?: boolean;
  }) {
    return this.deps.runtime.listAllRuntimes(opts);
  }

  listDevices(opts?: {
    q?: string;
    status?: ServerDeviceStatus;
    platform?: string;
    spaceId?: string;
    ownerUserId?: string;
    limit?: number;
    offset?: number;
  }) {
    return this.deps.devices.adminListDevices(opts);
  }

  inspectWal(): AdminWalSnapshot {
    const dbPending = this.deps.subscription.listPendingSettlements();
    const inMemoryPending = this.deps.runtime.listInMemoryPendingSettlements();
    return {
      dbPending,
      inMemoryPending,
      summary: {
        dbCount: dbPending.length,
        inMemoryCount: inMemoryPending.length,
        failedCount: dbPending.filter((item) => item.attempts > 0 || Boolean(item.lastError)).length,
        replayInProgress: this.deps.runtime.isWalReplayInProgress(),
      },
    };
  }
}
