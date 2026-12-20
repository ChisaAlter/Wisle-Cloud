import { randomBytes, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { and, desc, eq, inArray, isNull } from 'drizzle-orm';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { devices, spaces, users } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { sha256Hex } from '../auth/crypto.js';
import { IdentityService, newId } from '../identity/service.js';
import type { AdminAuditTx } from '../admin/audit.js';
import { AccountRemoteService } from './account-remote-service.js';
import {
  DeviceTunnelRegistry,
  type ActiveRpcInfo,
  type DeviceTunnelRegistryOptions,
  type RpcStreamFrame,
} from './registry.js';
import {
  assertDeviceVersionGate,
  resolveDeviceMethodTier,
  type DeviceTrustMode,
} from './version-gate.js';

export type ServerDeviceStatus = 'online_idle' | 'busy' | 'paired_offline' | 'revoked';

export interface PublicDeviceView {
  deviceId: string;
  spaceId: string;
  spaceName?: string | null;
  ownerUserId: string;
  serverId: string;
  name: string;
  platform: string;
  arch: string;
  clientVersion: string;
  protocolVersion: string;
  capabilities: string[];
  trustMode: DeviceTrustMode;
  sealIntact: boolean;
  status: ServerDeviceStatus;
  lastSeenAtMs: number | null;
  revokedAtMs: number | null;
  tombstoneReason: string | null;
  createdAtMs: number;
}

export interface DeviceRevokedEvent {
  deviceId: string;
  spaceId: string;
  ownerUserId: string;
  revokedAtMs: number;
  reason: string;
}

export interface DevicesServiceHooks {
  onDeviceRevoked?: (event: DeviceRevokedEvent) => void;
}

export interface AdminDeviceView extends PublicDeviceView {
  spaceName: string | null;
  ownerEmail: string | null;
  connectedAtMs: number | null;
  activeJobs: number;
}

const HelloFrameSchema = z.object({
  type: z.literal('device.hello'),
  deviceId: z.string().min(1).optional(),
  deviceSecret: z.string().min(1).optional(),
  clientVersion: z.string().min(1),
  protocolVersion: z.string().min(1),
  trustMode: z.enum(['off', 'observe', 'enforce']).optional(),
  sealIntact: z.boolean().optional(),
  capabilities: z.array(z.string()).optional(),
});

const TunnelFrameSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('device.ping'),
    seq: z.number().int().optional(),
    tsMs: z.number().optional(),
    activeJobs: z.number().int().min(0).optional(),
  }),
  z.object({
    type: z.literal('device.pong'),
    seq: z.number().int().optional(),
    tsMs: z.number().optional(),
    activeJobs: z.number().int().min(0).optional(),
  }),
  z.object({
    type: z.literal('device.trust_state'),
    trustMode: z.enum(['off', 'observe', 'enforce']),
    sealIntact: z.boolean(),
  }),
  z.object({
    type: z.literal('device.account_remote'),
    enabled: z.boolean(),
  }),
  z.object({
    type: z.literal('rpc.response'),
    rpcId: z.string().min(1),
    ok: z.boolean(),
    result: z.unknown().optional(),
    error: z
      .object({
        code: z.string().optional(),
        message: z.string().optional(),
      })
      .optional(),
  }),
  z.object({
    type: z.literal('rpc.stream'),
    rpcId: z.string().min(1),
    seq: z.number().int(),
    channel: z.string(),
    data: z.string(),
  }),
]);

export interface DevicesServiceOptions {
  registryOptions?: DeviceTunnelRegistryOptions;
}

export class DevicesService {
  readonly registry: DeviceTunnelRegistry;
  readonly accountRemote: AccountRemoteService;
  private readonly now: () => number;
  private hooks: DevicesServiceHooks = {};

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: DevicesServiceOptions = {},
  ) {
    this.now = options.registryOptions?.now ?? (() => Date.now());
    this.registry = new DeviceTunnelRegistry(options.registryOptions);
    this.accountRemote = new AccountRemoteService(this.db, this.identity, this.registry, {
      now: this.now,
    });
  }

  setHooks(hooks: DevicesServiceHooks): void {
    this.hooks = { ...this.hooks, ...hooks };
  }

  private toPublicView(row: typeof devices.$inferSelect): PublicDeviceView {
    let status: ServerDeviceStatus;
    if (row.revokedAtMs !== null) {
      status = 'revoked';
    } else {
      status = this.registry.getOnlineState(row.id) ?? 'paired_offline';
    }
    return {
      deviceId: row.id,
      spaceId: row.spaceId,
      ownerUserId: row.ownerUserId,
      serverId: this.config.serverId,
      name: row.name,
      platform: row.platform,
      arch: row.arch,
      clientVersion: row.clientVersion,
      protocolVersion: row.protocolVersion,
      capabilities: JSON.parse(row.capabilitiesJson) as string[],
      trustMode: (row.sealIntact ? row.trustMode : 'enforce') as DeviceTrustMode,
      sealIntact: row.sealIntact,
      status,
      lastSeenAtMs: row.lastSeenAtMs,
      revokedAtMs: row.revokedAtMs,
      tombstoneReason: row.tombstoneReason,
      createdAtMs: row.createdAtMs,
    };
  }

  registerDevice(
    actorUserId: string,
    input: {
      deviceId?: string;
      spaceId: string;
      name: string;
      platform: string;
      arch: string;
      clientVersion: string;
      protocolVersion: string;
      capabilities?: string[];
    },
  ) {
    this.identity.resolveExecutionContext(actorUserId, input.spaceId, { requireWrite: true });

    assertDeviceVersionGate({
      clientVersion: input.clientVersion,
      protocolVersion: input.protocolVersion,
      minClientVersion: this.config.minClientVersion,
      expectedProtocolVersion: this.config.protocolVersion,
    });

    const deviceId = input.deviceId?.trim() || newId('dev');
    const existing = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (existing) {
      if (existing.revokedAtMs !== null) {
        throw new AppError({
          code: 'DEVICE_REVOKED',
          status: 403,
          message: `Device ${deviceId} has a permanent revocation tombstone and cannot be re-registered`,
        });
      }
      if (existing.ownerUserId !== actorUserId) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Device ID already belongs to another user',
        });
      }
    }

    const deviceSecret = `dsec_${randomBytes(32).toString('base64url')}`;
    const secretHash = sha256Hex(deviceSecret);
    const now = Date.now();
    const capabilitiesJson = JSON.stringify(input.capabilities ?? []);

    if (existing) {
      this.db
        .update(devices)
        .set({
          spaceId: input.spaceId,
          name: input.name.trim(),
          platform: input.platform,
          arch: input.arch,
          clientVersion: input.clientVersion,
          protocolVersion: input.protocolVersion,
          secretHash,
          capabilitiesJson,
          updatedAtMs: now,
        })
        .where(eq(devices.id, deviceId))
        .run();
      this.registry.closeForReregister(deviceId, 'DEVICE_REREGISTERED');
    } else {
      this.db
        .insert(devices)
        .values({
          id: deviceId,
          spaceId: input.spaceId,
          ownerUserId: actorUserId,
          name: input.name.trim(),
          platform: input.platform,
          arch: input.arch,
          clientVersion: input.clientVersion,
          protocolVersion: input.protocolVersion,
          secretHash,
          capabilitiesJson,
          trustMode: 'enforce',
          sealIntact: true,
          lastSeenAtMs: null,
          revokedAtMs: null,
          tombstoneReason: null,
          createdAtMs: now,
          updatedAtMs: now,
        })
        .run();
    }

    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get()!;
    return {
      ...this.toPublicView(row),
      deviceSecret,
    };
  }

  listDevices(
    actorUserId: string,
    spaceId: string,
    opts: { includeRevoked?: boolean } = {},
  ): PublicDeviceView[] {
    const ctx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    const includeRevoked = opts.includeRevoked ?? true;
    const whereClause = includeRevoked
      ? eq(devices.spaceId, spaceId)
      : and(eq(devices.spaceId, spaceId), isNull(devices.revokedAtMs));
    const rows = this.db
      .select()
      .from(devices)
      .where(whereClause)
      .orderBy(desc(devices.createdAtMs), desc(devices.id))
      .all();
    return rows.map((r) => ({
      ...this.toPublicView(r),
      spaceName: ctx.space.name,
    }));
  }

  listAllUserDevices(
    actorUserId: string,
    opts: { includeRevoked?: boolean } = {},
  ): PublicDeviceView[] {
    const userSpaces = this.identity.listUserSpaces(actorUserId);
    if (userSpaces.length === 0) {
      return [];
    }
    const spaceNameById = new Map(userSpaces.map((s) => [s.id, s.name]));
    const spaceIds = [...spaceNameById.keys()];
    const includeRevoked = opts.includeRevoked ?? true;
    const whereClause = includeRevoked
      ? inArray(devices.spaceId, spaceIds)
      : and(inArray(devices.spaceId, spaceIds), isNull(devices.revokedAtMs));
    const rows = this.db
      .select()
      .from(devices)
      .where(whereClause)
      .orderBy(desc(devices.createdAtMs), desc(devices.id))
      .all();
    return rows.map((r) => ({
      ...this.toPublicView(r),
      spaceName: spaceNameById.get(r.spaceId) ?? null,
    }));
  }

  getDevice(actorUserId: string, deviceId: string): PublicDeviceView {
    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${deviceId} not found`,
      });
    }
    this.identity.resolveExecutionContext(actorUserId, row.spaceId);
    return this.toPublicView(row);
  }

  revokeDevice(actorUserId: string, deviceId: string, reason = 'Revoked by user'): PublicDeviceView {
    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${deviceId} not found`,
      });
    }
    const ctx = this.identity.resolveExecutionContext(actorUserId, row.spaceId, {
      requireWrite: true,
    });
    if (row.ownerUserId !== actorUserId && ctx.role !== 'owner' && ctx.role !== 'admin') {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Only the device owner or space admin can revoke this device',
      });
    }

    const now = Date.now();
    if (row.revokedAtMs === null) {
      this.db
        .update(devices)
        .set({
          revokedAtMs: now,
          tombstoneReason: reason,
          updatedAtMs: now,
        })
        .where(eq(devices.id, deviceId))
        .run();
    }

    this.registry.closeForRevoke(deviceId, 'DEVICE_REVOKED');
    this.accountRemote.onDeviceDisconnected(deviceId);
    const updated = this.db.select().from(devices).where(eq(devices.id, deviceId)).get()!;
    try {
      this.hooks.onDeviceRevoked?.({
        deviceId: updated.id,
        spaceId: updated.spaceId,
        ownerUserId: updated.ownerUserId,
        revokedAtMs: updated.revokedAtMs ?? now,
        reason,
      });
    } catch {
      // Ignore hook errors during revoke
    }
    return this.toPublicView(updated);
  }

  adminListDevices(
    filter: {
      q?: string;
      status?: ServerDeviceStatus;
      platform?: string;
      spaceId?: string;
      ownerUserId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): {
    items: AdminDeviceView[];
    summary: {
      total: number;
      onlineIdle: number;
      busy: number;
      offline: number;
      revoked: number;
    };
    total: number;
    limit: number;
    offset: number;
  } {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    const offset = Math.max(0, filter.offset ?? 0);
    const rows = this.db.select().from(devices).orderBy(desc(devices.createdAtMs)).all();
    const spaceNameById = new Map(
      this.db.select({ id: spaces.id, name: spaces.name }).from(spaces).all().map((s) => [s.id, s.name]),
    );
    const userEmailById = new Map(
      this.db.select({ id: users.id, email: users.email }).from(users).all().map((u) => [u.id, u.email]),
    );

    const summary = {
      total: rows.length,
      onlineIdle: 0,
      busy: 0,
      offline: 0,
      revoked: 0,
    };
    const search = filter.q?.trim().toLowerCase() ?? '';
    const platformFilter = filter.platform?.trim().toLowerCase() ?? '';

    const views: AdminDeviceView[] = rows.map((row) => {
      const base = this.toPublicView(row);
      if (base.status === 'revoked') summary.revoked += 1;
      else if (base.status === 'busy') summary.busy += 1;
      else if (base.status === 'online_idle') summary.onlineIdle += 1;
      else summary.offline += 1;

      const conn = this.registry.getConnection(row.id);
      return {
        ...base,
        spaceName: spaceNameById.get(row.spaceId) ?? null,
        ownerEmail: userEmailById.get(row.ownerUserId) ?? null,
        connectedAtMs: conn?.connectedAtMs ?? null,
        activeJobs: conn?.activeJobs ?? 0,
      };
    });

    const filtered = views.filter((item) => {
      if (filter.status && item.status !== filter.status) return false;
      if (filter.spaceId?.trim() && item.spaceId !== filter.spaceId.trim()) return false;
      if (filter.ownerUserId?.trim() && item.ownerUserId !== filter.ownerUserId.trim()) return false;
      if (platformFilter && item.platform.toLowerCase() !== platformFilter) return false;
      if (search) {
        const matched =
          item.deviceId.toLowerCase().includes(search) ||
          item.name.toLowerCase().includes(search) ||
          item.spaceId.toLowerCase().includes(search) ||
          (item.spaceName?.toLowerCase().includes(search) ?? false) ||
          item.ownerUserId.toLowerCase().includes(search) ||
          (item.ownerEmail?.toLowerCase().includes(search) ?? false);
        if (!matched) return false;
      }
      return true;
    });

    return {
      items: filtered.slice(offset, offset + limit),
      summary,
      total: filtered.length,
      limit,
      offset,
    };
  }

  adminRevokeDevice(
    deviceId: string,
    reason = 'Revoked by administrator',
    onCommitInTx?: (
      tx: AdminAuditTx,
      result: { device: AdminDeviceView; closedActiveTunnel: boolean },
    ) => void,
  ): {
    device: AdminDeviceView;
    closedActiveTunnel: boolean;
  } {
    const cleanReason = reason.trim() || 'Revoked by administrator';
    const closedActiveTunnel = this.registry.getOnlineState(deviceId) !== null;
    const outcome = this.db.transaction(
      (tx) => {
        const row = tx.select().from(devices).where(eq(devices.id, deviceId)).get();
        if (!row) {
          throw new AppError({
            code: 'DEVICE_NOT_FOUND',
            status: 404,
            message: `Device ${deviceId} not found`,
          });
        }

        const now = Date.now();
        if (row.revokedAtMs === null) {
          tx.update(devices)
            .set({
              revokedAtMs: now,
              tombstoneReason: cleanReason,
              updatedAtMs: now,
            })
            .where(eq(devices.id, deviceId))
            .run();
        }

        const updated = tx.select().from(devices).where(eq(devices.id, deviceId)).get()!;
        const spaceName =
          tx.select({ name: spaces.name }).from(spaces).where(eq(spaces.id, updated.spaceId)).get()
            ?.name ?? null;
        const ownerEmail =
          tx
            .select({ email: users.email })
            .from(users)
            .where(eq(users.id, updated.ownerUserId))
            .get()?.email ?? null;
        const result = {
          device: {
            ...this.toPublicView(updated),
            spaceName,
            ownerEmail,
            connectedAtMs: null,
            activeJobs: 0,
          },
          closedActiveTunnel,
        };
        onCommitInTx?.(tx, result);
        return result;
      },
      { behavior: 'immediate' },
    );

    this.registry.closeForRevoke(deviceId, 'DEVICE_REVOKED');
    try {
      this.hooks.onDeviceRevoked?.({
        deviceId: outcome.device.deviceId,
        spaceId: outcome.device.spaceId,
        ownerUserId: outcome.device.ownerUserId,
        revokedAtMs: outcome.device.revokedAtMs ?? Date.now(),
        reason: cleanReason,
      });
    } catch {
      // Ignore hook errors during admin revoke
    }
    return outcome;
  }

  async dispatchDeviceRpc(input: {
    rpcId?: string;
    actorUserId: string;
    deviceId: string;
    sessionId?: string;
    method: string;
    params?: unknown;
    timeoutMs?: number;
    standingGrantId?: string | null;
    signal?: AbortSignal;
    onStream?: (frame: RpcStreamFrame) => void;
  }): Promise<unknown> {
    if (input.method.trim() === 'account.remote') {
      throw new AppError({
        code: 'DEVICE_TRUST_DENIED',
        status: 403,
        message: 'account.remote must be invoked via /api/v1/devices/:id/account-remote',
      });
    }
    const row = this.db.select().from(devices).where(eq(devices.id, input.deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${input.deviceId} not found`,
      });
    }
    if (row.revokedAtMs !== null) {
      throw new AppError({
        code: 'DEVICE_REVOKED',
        status: 403,
        message: `Device ${input.deviceId} has been revoked`,
      });
    }

    const permissionTier = resolveDeviceMethodTier(input.method);
    if (permissionTier === 'computer-use' && input.standingGrantId) {
      throw new AppError({
        code: 'DEVICE_TRUST_DENIED',
        status: 403,
        message: 'Standing grants cannot authorize computer-use operations',
      });
    }
    const execCtx = this.identity.resolveExecutionContext(input.actorUserId, row.spaceId, {
      requireWrite: permissionTier !== 'read-only',
    });

    return this.registry.dispatchRpc({
      rpcId: input.rpcId,
      deviceId: row.id,
      spaceId: row.spaceId,
      sessionId: input.sessionId,
      actorUserId: execCtx.actorUserId,
      executionOwnerId: execCtx.executionOwnerId,
      permissionTier,
      method: input.method,
      params: input.params ?? {},
      timeoutMs: input.timeoutMs,
      standingGrantId: input.standingGrantId ?? null,
      signal: input.signal,
      onStream: input.onStream,
    });
  }

  listActiveDeviceRpcs(actorUserId: string, deviceId: string): ActiveRpcInfo[] {
    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${deviceId} not found`,
      });
    }
    this.identity.resolveExecutionContext(actorUserId, row.spaceId);
    return this.registry.listActiveRpcs(deviceId);
  }

  cancelDeviceRpc(
    actorUserId: string,
    deviceId: string,
    rpcId: string,
    reason = 'CANCELLED_BY_USER',
  ): { cancelled: boolean; rpcId: string } {
    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${deviceId} not found`,
      });
    }
    this.identity.resolveExecutionContext(actorUserId, row.spaceId, { requireWrite: true });
    const active = this.registry.listActiveRpcs(deviceId).find((item) => item.rpcId === rpcId);
    if (!active) {
      return { cancelled: false, rpcId };
    }
    return {
      cancelled: this.registry.cancelRpc(rpcId, reason),
      rpcId,
    };
  }

  /**
   * Handle outbound WebSocket device tunnel connection (`WSS /api/v1/devices/tunnel`).
   */
  handleTunnelConnection(socket: WebSocket, req: IncomingMessage): void {
    const headerDeviceId =
      typeof req.headers['x-wisle-device-id'] === 'string'
        ? req.headers['x-wisle-device-id'].trim()
        : undefined;
    const authHeader =
      typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    const headerSecretMatch = /^Device\s+(.+)$/i.exec(authHeader);
    const headerSecret = headerSecretMatch?.[1]?.trim();

    let authenticatedDeviceId: string | null = null;
    const handshakeTimer = setTimeout(() => {
      if (!authenticatedDeviceId) {
        socket.close(4001, 'HANDSHAKE_TIMEOUT');
      }
    }, 5000);

    socket.on('message', (rawData) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawData.toString('utf8'));
      } catch {
        socket.close(4002, 'INVALID_JSON');
        return;
      }

      if (!authenticatedDeviceId) {
        const helloRes = HelloFrameSchema.safeParse(parsed);
        if (!helloRes.success) {
          socket.close(4002, 'EXPECTED_DEVICE_HELLO');
          return;
        }
        const hello = helloRes.data;
        const deviceId = hello.deviceId || headerDeviceId;
        const deviceSecret = hello.deviceSecret || headerSecret;

        if (!deviceId || !deviceSecret) {
          socket.close(4001, 'UNAUTHORIZED');
          return;
        }

        const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
        if (!row) {
          socket.close(4004, 'DEVICE_NOT_FOUND');
          return;
        }
        if (row.revokedAtMs !== null) {
          socket.send(
            JSON.stringify({
              type: 'device.hello_error',
              code: 'DEVICE_REVOKED',
              message: 'Device has been revoked',
            }),
          );
          socket.close(4003, 'DEVICE_REVOKED');
          return;
        }

        const candidateHash = Buffer.from(sha256Hex(deviceSecret), 'utf8');
        const expectedHash = Buffer.from(row.secretHash, 'utf8');
        if (
          candidateHash.length !== expectedHash.length ||
          !timingSafeEqual(candidateHash, expectedHash)
        ) {
          socket.close(4001, 'UNAUTHORIZED');
          return;
        }

        try {
          assertDeviceVersionGate({
            clientVersion: hello.clientVersion,
            protocolVersion: hello.protocolVersion,
            minClientVersion: this.config.minClientVersion,
            expectedProtocolVersion: this.config.protocolVersion,
          });
        } catch (err) {
          const message = err instanceof Error ? err.message : 'Version gate rejected';
          socket.send(
            JSON.stringify({
              type: 'device.hello_error',
              code: 'DEVICE_VERSION_TOO_OLD',
              message,
              minClientVersion: this.config.minClientVersion,
            }),
          );
          socket.close(4009, 'DEVICE_VERSION_TOO_OLD');
          return;
        }

        clearTimeout(handshakeTimer);
        authenticatedDeviceId = row.id;

        const now = this.now();
        const sealIntact = hello.sealIntact ?? true;
        const trustMode: DeviceTrustMode = sealIntact ? (hello.trustMode ?? 'enforce') : 'enforce';

        this.db
          .update(devices)
          .set({
            clientVersion: hello.clientVersion,
            protocolVersion: hello.protocolVersion,
            trustMode,
            sealIntact,
            lastSeenAtMs: now,
            updatedAtMs: now,
          })
          .where(eq(devices.id, row.id))
          .run();

        this.registry.registerConnection({
          deviceId: row.id,
          spaceId: row.spaceId,
          ownerUserId: row.ownerUserId,
          clientVersion: hello.clientVersion,
          trustMode,
          sealIntact,
          socket,
          connectedAtMs: now,
          lastHeartbeatMs: now,
          activeJobs: 0,
        });

        const ownerUser = this.identity.getUserById(row.ownerUserId);
        socket.send(
          JSON.stringify({
            type: 'device.hello_ack',
            deviceId: row.id,
            spaceId: row.spaceId,
            serverId: this.config.serverId,
            heartbeatIntervalMs: this.registry.getHeartbeatIntervalMs(),
            heartbeatTimeoutMs: this.registry.getHeartbeatTimeoutMs(),
            serverTimeMs: now,
            userProfileUpdatedAtMs: ownerUser?.updatedAtMs ?? null,
          }),
        );
        return;
      }

      const frameRes = TunnelFrameSchema.safeParse(parsed);
      if (!frameRes.success) return;
      const frame = frameRes.data;

      if (frame.type === 'device.ping') {
        if (this.registry.getConnection(authenticatedDeviceId)?.socket !== socket) return;
        const now = this.now();
        this.registry.updateHeartbeat(authenticatedDeviceId, frame.activeJobs ?? 0, now);
        this.db
          .update(devices)
          .set({ lastSeenAtMs: now })
          .where(eq(devices.id, authenticatedDeviceId))
          .run();
        socket.send(
          JSON.stringify({
            type: 'device.pong',
            seq: frame.seq ?? 0,
            tsMs: now,
          }),
        );
      } else if (frame.type === 'device.pong') {
        if (this.registry.getConnection(authenticatedDeviceId)?.socket !== socket) return;
        const now = this.now();
        this.registry.updateHeartbeat(authenticatedDeviceId, frame.activeJobs ?? 0, now);
        this.db
          .update(devices)
          .set({ lastSeenAtMs: now })
          .where(eq(devices.id, authenticatedDeviceId))
          .run();
      } else if (frame.type === 'device.trust_state') {
        const effectiveMode = frame.sealIntact ? frame.trustMode : 'enforce';
        this.registry.updateTrustState(authenticatedDeviceId, effectiveMode, frame.sealIntact);
        this.db
          .update(devices)
          .set({
            trustMode: effectiveMode,
            sealIntact: frame.sealIntact,
            updatedAtMs: Date.now(),
          })
          .where(eq(devices.id, authenticatedDeviceId))
          .run();
      } else if (frame.type === 'device.account_remote') {
        const updated = this.registry.setAccountRemoteEnabled(
          authenticatedDeviceId,
          socket,
          frame.enabled,
        );
        if (updated) {
          this.accountRemote.onDeviceStateChanged(authenticatedDeviceId, frame.enabled);
        }
      } else if (frame.type === 'rpc.stream') {
        this.registry.handleRpcStream({
          rpcId: frame.rpcId,
          seq: frame.seq,
          channel: frame.channel,
          data: frame.data,
        });
      } else if (frame.type === 'rpc.response') {
        this.registry.handleRpcResponse(frame);
      }
    });

    socket.on('close', () => {
      clearTimeout(handshakeTimer);
      if (authenticatedDeviceId) {
        const wasCurrent = this.registry.getConnection(authenticatedDeviceId)?.socket === socket;
        this.registry.unregisterConnection(authenticatedDeviceId, socket);
        if (wasCurrent) {
          this.accountRemote.onDeviceDisconnected(authenticatedDeviceId);
        }
      }
    });
  }
}
