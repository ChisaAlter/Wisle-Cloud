import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { and, desc, eq, inArray, isNull, lte } from 'drizzle-orm';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  deviceAuthChallenges,
  deviceCloudShareAuditLogs,
  devices,
  spaceMembers,
  spaces,
  users,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { isValidMachineId } from '../../shared/peer-id.js';
import { sha256Hex } from '../auth/crypto.js';
import { hasForbiddenTokenInQuery } from '../auth/middleware.js';
import { IdentityService, newId } from '../identity/service.js';
import type { AdminAuditTx } from '../admin/audit.js';
import {
  DEFAULT_SHARE_CAPABILITIES,
  type CredentialRevokedEventPayload,
  type DeviceEventBroadcaster,
  type DeviceEventPayload,
  type DeviceSnapshotItem,
  type LiveShareGateway,
  type PeerBotSummary,
  type PeerSessionSummary,
  type PeerWorkspaceSummary,
  type ShareCapability,
} from '../live-share/types.js';
import { AccountRemoteService } from './account-remote-service.js';
import {
  DeviceTunnelRegistry,
  type ActiveDeviceConnection,
  type ActiveRpcInfo,
  type DeviceTunnelRegistryOptions,
  type RpcStreamFrame,
} from './registry.js';
import {
  assertDeviceVersionGate,
  resolveDeviceMethodTier,
  type DeviceTrustMode,
  type PermissionTier,
} from './version-gate.js';
import { extractDeviceRpcStandingGrantScope } from '../runtime/standing-grant-policy.js';

export type ServerDeviceStatus = 'online_idle' | 'busy' | 'paired_offline' | 'revoked';

export interface PublicDeviceView {
  id: string;
  deviceId: string;
  machineId: string | null;
  spaceId: string;
  spaceName?: string | null;
  ownerUserId: string;
  serverId: string;
  name: string;
  hostname: string;
  alias: string | null;
  platform: string;
  os: string;
  arch: string;
  clientVersion: string;
  protocolVersion: string;
  capabilities: string[];
  trustMode: DeviceTrustMode;
  sealIntact: boolean;
  status: ServerDeviceStatus;
  state: 'active' | 'tombstone';
  online: boolean;
  cloudShareEnabled: boolean;
  cloudSharing: boolean;
  shareCapabilities: ShareCapability[];
  lastSeenAtMs: number | null;
  updatedAtMs: number;
  revokedAtMs: number | null;
  revoked: boolean;
  tombstoneReason: string | null;
  ed25519PublicKey?: string | null;
  keyFingerprint?: string | null;
  createdAtMs: number;
}

export interface DeviceCloudShareResult {
  deviceId: string;
  spaceId: string;
  machineId: string | null;
  enabled: boolean;
  cloudShareEnabled: boolean;
  shareCapabilities: ShareCapability[];
  updatedAtMs: number;
}

export interface DeviceRevokedEvent {
  deviceId: string;
  spaceId: string;
  ownerUserId: string;
  machineId: string | null;
  revokedAtMs: number;
  reason: string;
}

export interface DevicesServiceHooks {
  onDeviceRevoked?: (event: DeviceRevokedEvent) => void;
  onDevicesUpdated?: (event: DeviceEventPayload) => void;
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
  challengeId: z.string().min(1).optional(),
  signature: z.string().min(1).optional(),
  clientVersion: z.string().min(1),
  protocolVersion: z.string().min(1),
  trustMode: z.enum(['off', 'observe', 'enforce']).optional(),
  sealIntact: z.boolean().optional(),
  capabilities: z.array(z.string()).optional(),
  machineId: z.string().min(1).optional(),
  hostname: z.string().min(1).max(200).optional(),
  alias: z.string().min(1).max(120).optional(),
});

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const DEVICE_CHALLENGE_TTL_MS = 60_000;

export function buildDeviceChallengeMessage(
  deviceId: string,
  challengeId: string,
  nonce: string,
): string {
  return `wisle-device-auth-v2:${deviceId}:${challengeId}:${nonce}`;
}

export function normalizeEd25519PublicKey(rawInput: string): {
  pem: string;
  fingerprint: string;
  keyObject: KeyObject;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'ed25519PublicKey must not be empty',
    });
  }
  let keyObject: KeyObject;
  try {
    if (trimmed.includes('BEGIN PUBLIC KEY')) {
      keyObject = createPublicKey(trimmed);
    } else {
      const normalizedB64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const rawBytes = Buffer.from(normalizedB64, 'base64');
      if (rawBytes.length === 32) {
        keyObject = createPublicKey({
          key: Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]),
          format: 'der',
          type: 'spki',
        });
      } else {
        keyObject = createPublicKey({
          key: rawBytes,
          format: 'der',
          type: 'spki',
        });
      }
    }
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Invalid Ed25519 public key encoding (expected PEM SPKI or 32-byte base64/base64url raw key)',
    });
  }
  if (keyObject.asymmetricKeyType !== 'ed25519') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Expected Ed25519 public key, received ${keyObject.asymmetricKeyType ?? 'unknown'}`,
    });
  }
  const spkiDer = keyObject.export({ format: 'der', type: 'spki' });
  const pem = keyObject.export({ format: 'pem', type: 'spki' }).toString();
  const fingerprint = createHash('sha256').update(spkiDer).digest('hex');
  return { pem, fingerprint, keyObject };
}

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
    type: z.literal('device.cloud_share'),
    enabled: z.boolean(),
    machineId: z.string().nullable().optional(),
    shareCapabilities: z.array(z.string()).optional(),
  }),
  z.object({
    type: z.literal('device.going_offline'),
    reason: z.string().optional(),
    tsMs: z.number().optional(),
    machineId: z.string().nullable().optional(),
  }),
  z.object({
    type: z.literal('share.catalog_sync'),
    machineId: z.string().min(1),
    deviceId: z.string().optional(),
    hostName: z.string().optional(),
    platform: z.string().optional(),
    scratchCwd: z.string().nullable().optional(),
    generatedAtMs: z.number().optional(),
    truncated: z.boolean().optional(),
    workspaces: z.array(z.record(z.string(), z.unknown())).optional(),
    sessions: z.array(z.record(z.string(), z.unknown())).optional(),
    bots: z.array(z.record(z.string(), z.unknown())).optional(),
    pinnedSessionIds: z.array(z.string()).optional(),
    archivedSessionIds: z.array(z.string()).optional(),
  }),
  z.object({
    type: z.literal('share.catalog_delta'),
    machineId: z.string().min(1),
    deviceId: z.string().optional(),
    hostName: z.string().optional(),
    platform: z.string().optional(),
    scratchCwd: z.string().nullable().optional(),
    tsMs: z.number().optional(),
    workspacesUpsert: z.array(z.record(z.string(), z.unknown())).optional(),
    workspacesRemove: z.array(z.string()).optional(),
    sessionsUpsert: z.array(z.record(z.string(), z.unknown())).optional(),
    sessionsRemove: z.array(z.string()).optional(),
    botsUpsert: z.array(z.record(z.string(), z.unknown())).optional(),
    botsRemove: z.array(z.string()).optional(),
    botsChanged: z.boolean().optional(),
    pinnedSessionIds: z.array(z.string()).optional(),
    archivedSessionIds: z.array(z.string()).optional(),
  }),
  z.object({
    type: z.literal('share.evict'),
    machineId: z.string().min(1),
    workspaceIds: z.array(z.string()).optional(),
    sessionIds: z.array(z.string()).optional(),
    botIds: z.array(z.string()).optional(),
  }),
  z.object({
    type: z.literal('bot.events_changed'),
    machineId: z.string().min(1),
    event: z.record(z.string(), z.unknown()),
  }),
  z.object({
    type: z.literal('stream.item'),
    streamId: z.string().min(1),
    seq: z.number().int().optional(),
    value: z.unknown(),
  }),
  z.object({
    type: z.literal('stream.end'),
    streamId: z.string().min(1),
    reason: z.string().optional(),
  }),
  z.object({
    type: z.literal('stream.error'),
    streamId: z.string().min(1),
    error: z.object({
      code: z.string().min(1),
      message: z.string(),
      details: z.record(z.string(), z.unknown()).optional(),
    }),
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
        details: z.record(z.string(), z.unknown()).optional(),
        retryable: z.boolean().optional(),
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

function normalizeShareCapabilities(raw?: readonly string[] | null): ShareCapability[] {
  if (!Array.isArray(raw)) return [...DEFAULT_SHARE_CAPABILITIES];
  const seen = new Set<string>();
  const out: ShareCapability[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out.length > 0 ? out : [...DEFAULT_SHARE_CAPABILITIES];
}

function parseShareCapabilitiesJson(raw: string | null | undefined): ShareCapability[] {
  if (!raw) return [...DEFAULT_SHARE_CAPABILITIES];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return normalizeShareCapabilities(parsed);
    }
  } catch {
    // Fallback to default capabilities on corrupt JSON
  }
  return [...DEFAULT_SHARE_CAPABILITIES];
}

function formatRevokeCloseReason(reason: string): string {
  return /second[-_]factor/i.test(reason) ? 'DEVICE_REVOKED:second-factor' : 'DEVICE_REVOKED';
}

export type DeviceStandingGrantVerifier = (input: {
  actorUserId: string;
  spaceId: string;
  grantId: string;
  deviceId: string;
  toolName: string;
  requiredTier: PermissionTier;
  logicalRepoKey?: string | null;
  path?: string;
  command?: string;
}) => void;

export interface DevicesServiceOptions {
  registryOptions?: DeviceTunnelRegistryOptions;
  liveShare?: LiveShareGateway;
  broadcaster?: DeviceEventBroadcaster;
  standingGrantVerifier?: DeviceStandingGrantVerifier;
}

export class DevicesService {
  modelRelay?: import('../models/relay.js').ModelRelay;
  readonly registry: DeviceTunnelRegistry;
  readonly accountRemote: AccountRemoteService;
  private readonly now: () => number;
  private hooks: DevicesServiceHooks = {};
  private liveShare?: LiveShareGateway;
  private broadcaster?: DeviceEventBroadcaster;
  private standingGrantVerifier?: DeviceStandingGrantVerifier;
  private lastDeviceEventAtMs = 0;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: DevicesServiceOptions = {},
  ) {
    this.now = options.registryOptions?.now ?? (() => Date.now());
    this.liveShare = options.liveShare;
    this.broadcaster = options.broadcaster;
    this.standingGrantVerifier = options.standingGrantVerifier;
    const userOnStale = options.registryOptions?.onStaleDisconnected;
    this.registry = new DeviceTunnelRegistry({
      maxInFlightRpcsPerDevice: this.config.maxInFlightRpcsPerDevice,
      maxGlobalInFlightRpcs: this.config.maxGlobalInFlightRpcs,
      ...options.registryOptions,
      onStaleDisconnected: (conn) => {
        this.handleStaleDisconnected(conn);
        userOnStale?.(conn);
      },
    });
    this.accountRemote = new AccountRemoteService(this.db, this.identity, this.registry, {
      now: this.now,
    });
  }

  setHooks(hooks: DevicesServiceHooks): void {
    this.hooks = { ...this.hooks, ...hooks };
  }

  setLiveShare(liveShare: LiveShareGateway): void {
    this.liveShare = liveShare;
  }

  setEventBroadcaster(broadcaster: DeviceEventBroadcaster): void {
    this.broadcaster = broadcaster;
  }

  setStandingGrantVerifier(verifier: DeviceStandingGrantVerifier): void {
    this.standingGrantVerifier = verifier;
  }

  private nextDeviceEventTs(): number {
    const next = Math.max(this.now(), this.lastDeviceEventAtMs + 1);
    this.lastDeviceEventAtMs = next;
    return next;
  }

  private handleStaleDisconnected(conn: ActiveDeviceConnection): void {
    this.accountRemote.onDeviceDisconnected(conn.deviceId);
    this.liveShare?.handleUnexpectedDisconnect({
      ownerUserId: conn.ownerUserId,
      spaceId: conn.spaceId,
      deviceId: conn.deviceId,
      machineId: conn.machineId ?? undefined,
    });
    const row = this.db.select().from(devices).where(eq(devices.id, conn.deviceId)).get();
    if (row) {
      this.emitDevicesUpdated(row.ownerUserId, {
        spaceId: row.spaceId,
        action: 'offline',
        device: this.toPublicView(row),
      });
    }
  }

  resolveVerifiedAccountHubSpaceId(userId: string): string | null {
    const row = this.db
      .select({ spaceId: spaces.id })
      .from(spaceMembers)
      .innerJoin(spaces, eq(spaceMembers.spaceId, spaces.id))
      .where(
        and(
          eq(spaceMembers.userId, userId),
          eq(spaceMembers.role, 'owner'),
          eq(spaces.kind, 'personal'),
          eq(spaces.ownerUserId, userId),
        ),
      )
      .get();
    return row?.spaceId ?? null;
  }

  private toSnapshotItem(view: PublicDeviceView): DeviceSnapshotItem {
    return {
      id: view.id,
      deviceId: view.deviceId,
      machineId: view.machineId,
      name: view.name,
      hostname: view.hostname,
      alias: view.alias,
      platform: view.platform,
      os: view.os,
      arch: view.arch,
      clientVersion: view.clientVersion,
      status: view.status,
      state: view.state,
      online: view.online,
      cloudShareEnabled: view.cloudShareEnabled,
      shareCapabilities: view.shareCapabilities,
      lastSeenAtMs: view.lastSeenAtMs,
      updatedAtMs: view.updatedAtMs,
      revoked: view.revoked,
    };
  }

  private buildOwnerDeviceSnapshot(ownerUserId: string): DeviceSnapshotItem[] {
    const rows = this.db
      .select()
      .from(devices)
      .where(eq(devices.ownerUserId, ownerUserId))
      .orderBy(desc(devices.createdAtMs), desc(devices.id))
      .all();
    return rows.map((row) => this.toSnapshotItem(this.toPublicView(row)));
  }

  private emitDevicesUpdated(
    ownerUserId: string,
    info: {
      spaceId?: string | null;
      action: DeviceEventPayload['action'];
      device?: PublicDeviceView;
      revoked?: boolean;
      boundDeviceId?: string | null;
    },
  ): void {
    const updatedAtMs = this.nextDeviceEventTs();
    const snapshot = this.buildOwnerDeviceSnapshot(ownerUserId);
    const deviceSnap = info.device ? this.toSnapshotItem(info.device) : undefined;
    const payload: DeviceEventPayload = {
      type: 'devices.updated',
      ownerUserId,
      spaceId: info.spaceId ?? info.device?.spaceId ?? null,
      action: info.action,
      ...(info.device ? { deviceId: info.device.deviceId, machineId: info.device.machineId } : {}),
      ...(info.revoked !== undefined ? { revoked: info.revoked } : {}),
      ...(info.boundDeviceId !== undefined ? { boundDeviceId: info.boundDeviceId } : {}),
      ...(deviceSnap ? { device: deviceSnap } : {}),
      devices: snapshot,
      updatedAtMs,
    };
    try {
      this.hooks.onDevicesUpdated?.(payload);
    } catch {
      // Isolate hook errors
    }
    try {
      this.broadcaster?.broadcastDevicesUpdated(payload);
    } catch {
      // Isolate broadcaster errors
    }
  }

  broadcastCredentialRevoked(
    ownerUserId: string,
    payload: CredentialRevokedEventPayload,
  ): number {
    const sent = this.registry.broadcastCredentialRevoked(ownerUserId, payload);
    try {
      this.broadcaster?.broadcastCredentialRevoked({
        ...payload,
        ownerUserId: payload.ownerUserId ?? ownerUserId,
      });
    } catch {
      // Isolate broadcaster errors
    }
    return sent;
  }

  private toPublicView(row: typeof devices.$inferSelect): PublicDeviceView {
    let status: ServerDeviceStatus;
    if (row.revokedAtMs !== null) {
      status = 'revoked';
    } else {
      status = this.registry.getOnlineState(row.id) ?? 'paired_offline';
    }
    const revoked = row.revokedAtMs !== null;
    const online = status === 'online_idle' || status === 'busy';
    const cloudShareEnabled = !revoked && Boolean(row.cloudShareEnabled);
    const shareCapabilities = parseShareCapabilitiesJson(row.shareCapabilitiesJson);
    return {
      id: row.id,
      deviceId: row.id,
      machineId: row.machineId ?? null,
      spaceId: row.spaceId,
      ownerUserId: row.ownerUserId,
      serverId: this.config.serverId,
      name: row.name,
      hostname: row.hostname?.trim() || row.name,
      alias: row.alias ?? null,
      platform: row.platform,
      os: row.platform,
      arch: row.arch,
      clientVersion: row.clientVersion,
      protocolVersion: row.protocolVersion,
      capabilities: JSON.parse(row.capabilitiesJson) as string[],
      trustMode: (row.sealIntact ? row.trustMode : 'enforce') as DeviceTrustMode,
      sealIntact: row.sealIntact,
      status,
      state: revoked ? 'tombstone' : 'active',
      online,
      cloudShareEnabled,
      cloudSharing: cloudShareEnabled,
      shareCapabilities,
      lastSeenAtMs: row.lastSeenAtMs,
      updatedAtMs: row.updatedAtMs,
      revokedAtMs: row.revokedAtMs,
      revoked,
      tombstoneReason: row.tombstoneReason,
      ...(row.ed25519PublicKey ? { ed25519PublicKey: row.ed25519PublicKey } : {}),
      ...(row.keyFingerprint ? { keyFingerprint: row.keyFingerprint } : {}),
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
      machineId?: string;
      hostname?: string;
      alias?: string;
      ed25519PublicKey?: string;
    },
  ) {
    this.identity.resolveExecutionContext(actorUserId, input.spaceId, { requireWrite: true });

    assertDeviceVersionGate({
      clientVersion: input.clientVersion,
      protocolVersion: input.protocolVersion,
      minClientVersion: this.config.minClientVersion,
      expectedProtocolVersion: this.config.protocolVersion,
    });

    let normalizedMachineId: string | undefined;
    if (input.machineId !== undefined && input.machineId.trim() !== '') {
      const candidate = input.machineId.trim();
      if (!isValidMachineId(candidate)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'machineId must match ^mch_[0-9a-f]{32}$',
        });
      }
      normalizedMachineId = candidate;
    }
    const normalizedHostname = input.hostname?.trim() || undefined;
    const normalizedAlias = input.alias?.trim() || undefined;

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
    const normalizedEd25519 = input.ed25519PublicKey
      ? normalizeEd25519PublicKey(input.ed25519PublicKey)
      : null;
    const now = this.now();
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
          ...(normalizedEd25519
            ? {
                ed25519PublicKey: normalizedEd25519.pem,
                keyFingerprint: normalizedEd25519.fingerprint,
              }
            : {}),
          capabilitiesJson,
          ...(normalizedMachineId !== undefined ? { machineId: normalizedMachineId } : {}),
          ...(normalizedHostname !== undefined ? { hostname: normalizedHostname } : {}),
          ...(normalizedAlias !== undefined ? { alias: normalizedAlias } : {}),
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
          machineId: normalizedMachineId ?? null,
          cloudShareEnabled: false,
          shareCapabilitiesJson: JSON.stringify(DEFAULT_SHARE_CAPABILITIES),
          hostname: normalizedHostname ?? input.name.trim(),
          alias: normalizedAlias ?? null,
          platform: input.platform,
          arch: input.arch,
          clientVersion: input.clientVersion,
          protocolVersion: input.protocolVersion,
          secretHash,
          ed25519PublicKey: normalizedEd25519?.pem ?? null,
          keyFingerprint: normalizedEd25519?.fingerprint ?? null,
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
    const view = this.toPublicView(row);
    this.emitDevicesUpdated(actorUserId, {
      spaceId: row.spaceId,
      action: 'registered',
      device: view,
    });
    return {
      ...view,
      deviceSecret,
    };
  }

  createDeviceChallenge(
    actorUserId: string,
    deviceId: string,
  ): {
    challengeId: string;
    deviceId: string;
    nonce: string;
    messageToSign: string;
    expiresAtMs: number;
    keyFingerprint: string;
  } {
    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${deviceId} not found`,
      });
    }
    if (row.ownerUserId !== actorUserId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: `User ${actorUserId} does not own device ${deviceId}`,
      });
    }
    if (row.revokedAtMs !== null) {
      throw new AppError({
        code: 'DEVICE_REVOKED',
        status: 403,
        message: `Device ${deviceId} has been revoked`,
      });
    }
    if (!row.ed25519PublicKey || !row.keyFingerprint) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Device ${deviceId} does not have an Ed25519 public key registered`,
      });
    }

    const now = this.now();
    this.db
      .delete(deviceAuthChallenges)
      .where(lte(deviceAuthChallenges.expiresAtMs, now))
      .run();

    const challengeId = newId('dch');
    const nonce = randomBytes(32).toString('base64url');
    const expiresAtMs = now + DEVICE_CHALLENGE_TTL_MS;

    this.db
      .insert(deviceAuthChallenges)
      .values({
        challengeId,
        deviceId,
        nonce,
        expiresAtMs,
        consumedAtMs: null,
        createdAtMs: now,
      })
      .run();

    return {
      challengeId,
      deviceId,
      nonce,
      messageToSign: buildDeviceChallengeMessage(deviceId, challengeId, nonce),
      expiresAtMs,
      keyFingerprint: row.keyFingerprint,
    };
  }

  verifyDeviceChallengeSignature(
    deviceId: string,
    challengeId: string,
    signatureBase64OrUrl: string,
    opts?: { expectedOwnerUserId?: string },
  ): { verified: true; deviceId: string; keyFingerprint: string; verifiedAtMs: number } {
    const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
    if (!row) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${deviceId} not found`,
      });
    }
    if (opts?.expectedOwnerUserId && row.ownerUserId !== opts.expectedOwnerUserId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: `User ${opts.expectedOwnerUserId} does not own device ${deviceId}`,
      });
    }
    if (row.revokedAtMs !== null) {
      throw new AppError({
        code: 'DEVICE_REVOKED',
        status: 403,
        message: `Device ${deviceId} has been revoked`,
      });
    }
    if (!row.ed25519PublicKey || !row.keyFingerprint) {
      throw new AppError({
        code: 'DEVICE_CHALLENGE_INVALID',
        status: 401,
        message: `Device ${deviceId} has no registered Ed25519 public key`,
      });
    }

    const now = this.now();
    const challenge = this.db
      .select()
      .from(deviceAuthChallenges)
      .where(
        and(
          eq(deviceAuthChallenges.challengeId, challengeId),
          eq(deviceAuthChallenges.deviceId, deviceId),
        ),
      )
      .get();
    if (!challenge || challenge.consumedAtMs !== null || challenge.expiresAtMs <= now) {
      throw new AppError({
        code: 'DEVICE_CHALLENGE_INVALID',
        status: 401,
        message: 'Device challenge is invalid, expired, or already consumed',
      });
    }

    const normalizedSig = signatureBase64OrUrl.trim().replace(/-/g, '+').replace(/_/g, '/');
    const sigBuf = Buffer.from(normalizedSig, 'base64');
    if (sigBuf.length !== 64) {
      throw new AppError({
        code: 'DEVICE_CHALLENGE_INVALID',
        status: 401,
        message: 'Invalid Ed25519 signature length',
      });
    }

    const { keyObject } = normalizeEd25519PublicKey(row.ed25519PublicKey);
    const message = Buffer.from(
      buildDeviceChallengeMessage(deviceId, challengeId, challenge.nonce),
      'utf8',
    );
    const valid = cryptoVerify(null, message, keyObject, sigBuf);
    if (!valid) {
      throw new AppError({
        code: 'DEVICE_CHALLENGE_INVALID',
        status: 401,
        message: 'Ed25519 challenge signature verification failed',
      });
    }

    // Atomic single-use challenge consumption
    const consumed = this.db
      .update(deviceAuthChallenges)
      .set({ consumedAtMs: now })
      .where(
        and(
          eq(deviceAuthChallenges.challengeId, challengeId),
          eq(deviceAuthChallenges.deviceId, deviceId),
          isNull(deviceAuthChallenges.consumedAtMs),
        ),
      )
      .run();
    if (consumed.changes !== 1) {
      throw new AppError({
        code: 'DEVICE_CHALLENGE_INVALID',
        status: 401,
        message: 'Device challenge has already been consumed',
      });
    }

    return {
      verified: true,
      deviceId,
      keyFingerprint: row.keyFingerprint,
      verifiedAtMs: now,
    };
  }

  /**
   * Toggle per-machine Cloud Sharing (`PUT /api/v1/spaces/:spaceId/devices/:deviceId/cloud-share`, Contract §3.7).
   * Persists control-plane state + audit log; executes 0ms RAM eviction on disable (never touches cloud-sandbox).
   */
  setDeviceCloudShare(
    actorUserId: string,
    input: {
      spaceId: string;
      deviceId: string;
      enabled: boolean;
      machineId?: string | null;
      shareCapabilities?: string[];
    },
  ): DeviceCloudShareResult {
    const accountHubSpaceId = this.resolveVerifiedAccountHubSpaceId(actorUserId);
    if (!accountHubSpaceId || accountHubSpaceId !== input.spaceId) {
      throw new AppError({
        code: 'CLOUD_SHARE_SPACE_MISMATCH',
        status: 403,
        message: 'Cloud sharing is only permitted on your verified personal Account Hub space',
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
    if (row.ownerUserId !== actorUserId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Only the device owner can modify cloud sharing settings',
      });
    }
    if (row.revokedAtMs !== null) {
      throw new AppError({
        code: 'DEVICE_REVOKED',
        status: 403,
        message: `Device ${input.deviceId} has been revoked`,
      });
    }

    let candidateMachineId: string | null = row.machineId ?? null;
    if (input.machineId !== undefined && input.machineId !== null && input.machineId.trim() !== '') {
      const trimmed = input.machineId.trim();
      if (!isValidMachineId(trimmed)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'machineId must match ^mch_[0-9a-f]{32}$',
        });
      }
      candidateMachineId = trimmed;
    }

    if (input.enabled && (!candidateMachineId || !isValidMachineId(candidateMachineId))) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'A valid machineId (^mch_[0-9a-f]{32}$) is required when enabling cloud sharing',
      });
    }

    const shareCapabilities = normalizeShareCapabilities(
      input.shareCapabilities ?? parseShareCapabilitiesJson(row.shareCapabilitiesJson),
    );
    const shareCapabilitiesJson = JSON.stringify(shareCapabilities);
    const now = this.now();

    this.db
      .update(devices)
      .set({
        cloudShareEnabled: input.enabled,
        machineId: candidateMachineId,
        shareCapabilitiesJson,
        updatedAtMs: now,
      })
      .where(eq(devices.id, row.id))
      .run();

    this.db
      .insert(deviceCloudShareAuditLogs)
      .values({
        id: newId('dcsa'),
        actorUserId,
        spaceId: input.spaceId,
        deviceId: row.id,
        machineId: candidateMachineId,
        enabled: input.enabled,
        shareCapabilitiesJson,
        createdAtMs: now,
      })
      .run();

    this.registry.updateCloudShareState(row.id, {
      enabled: input.enabled,
      machineId: candidateMachineId,
      shareCapabilities,
    });

    if (!input.enabled) {
      // 0ms immediate Plane A RAM eviction (NEVER touches cloud-sandbox!)
      this.liveShare?.evictDevice(row.id, { reason: 'cloud-share-disabled', immediate: true });
      if (candidateMachineId) {
        this.liveShare?.evictMachine(actorUserId, candidateMachineId, {
          reason: 'cloud-share-disabled',
          immediate: true,
        });
      }
    }

    const updated = this.db.select().from(devices).where(eq(devices.id, row.id)).get()!;
    this.emitDevicesUpdated(actorUserId, {
      spaceId: input.spaceId,
      action: 'cloud_share_updated',
      device: this.toPublicView(updated),
    });

    return {
      deviceId: row.id,
      spaceId: input.spaceId,
      machineId: candidateMachineId,
      enabled: input.enabled,
      cloudShareEnabled: input.enabled,
      shareCapabilities,
      updatedAtMs: now,
    };
  }

  listDevices(
    actorUserId: string,
    spaceId: string,
    opts: { includeRevoked?: boolean } = {},
  ): PublicDeviceView[] {
    const ctx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    const includeRevoked = opts.includeRevoked ?? false;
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
    const includeRevoked = opts.includeRevoked ?? false;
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

    const now = this.now();
    if (row.revokedAtMs === null) {
      this.db
        .update(devices)
        .set({
          revokedAtMs: now,
          cloudShareEnabled: false,
          tombstoneReason: reason,
          updatedAtMs: now,
        })
        .where(eq(devices.id, deviceId))
        .run();
    }

    const closeReason = formatRevokeCloseReason(reason);
    this.registry.closeForRevoke(deviceId, closeReason);
    this.accountRemote.onDeviceDisconnected(deviceId);
    // 0ms immediate Plane A RAM eviction on device revoke (§3.8)
    this.liveShare?.evictDevice(deviceId, { reason, immediate: true });
    if (row.machineId) {
      this.liveShare?.evictMachine(row.ownerUserId, row.machineId, { reason, immediate: true });
    }
    const updated = this.db.select().from(devices).where(eq(devices.id, deviceId)).get()!;
    const view = this.toPublicView(updated);
    try {
      this.hooks.onDeviceRevoked?.({
        deviceId: updated.id,
        spaceId: updated.spaceId,
        ownerUserId: updated.ownerUserId,
        machineId: updated.machineId ?? null,
        revokedAtMs: updated.revokedAtMs ?? now,
        reason,
      });
    } catch {
      // Ignore hook errors during revoke
    }
    this.emitDevicesUpdated(updated.ownerUserId, {
      spaceId: updated.spaceId,
      action: 'revoked',
      device: view,
      revoked: true,
      boundDeviceId: null,
    });
    return view;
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

        const now = this.now();
        if (row.revokedAtMs === null) {
          tx.update(devices)
            .set({
              revokedAtMs: now,
              cloudShareEnabled: false,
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

    const closeReason = formatRevokeCloseReason(cleanReason);
    this.registry.closeForRevoke(deviceId, closeReason);
    this.accountRemote.onDeviceDisconnected(deviceId);
    this.liveShare?.evictDevice(deviceId, { reason: cleanReason, immediate: true });
    if (outcome.device.machineId) {
      this.liveShare?.evictMachine(outcome.device.ownerUserId, outcome.device.machineId, {
        reason: cleanReason,
        immediate: true,
      });
    }
    try {
      this.hooks.onDeviceRevoked?.({
        deviceId: outcome.device.deviceId,
        spaceId: outcome.device.spaceId,
        ownerUserId: outcome.device.ownerUserId,
        machineId: outcome.device.machineId,
        revokedAtMs: outcome.device.revokedAtMs ?? this.now(),
        reason: cleanReason,
      });
    } catch {
      // Ignore hook errors during admin revoke
    }
    this.emitDevicesUpdated(outcome.device.ownerUserId, {
      spaceId: outcome.device.spaceId,
      action: 'revoked',
      device: outcome.device,
      revoked: true,
      boundDeviceId: null,
    });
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

    if (input.method === 'host.session.create' && row.ownerUserId !== input.actorUserId) {
      throw new AppError({
        code: 'DEVICE_TRUST_DENIED',
        status: 403,
        message: 'Only the device owner can create a session on this device',
      });
    }

    if (input.standingGrantId) {
      if (!this.standingGrantVerifier) {
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message: 'Standing grant verifier is not configured',
          details: { reason: 'STANDING_GRANT_VERIFIER_UNAVAILABLE' },
        });
      }
      const extracted = extractDeviceRpcStandingGrantScope(input.method, input.params);
      if (!extracted.ok) {
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message: extracted.message,
          details: { reason: extracted.reason },
        });
      }
      try {
        this.standingGrantVerifier({
          actorUserId: execCtx.actorUserId,
          spaceId: row.spaceId,
          grantId: input.standingGrantId,
          deviceId: row.id,
          toolName: input.method,
          requiredTier: permissionTier,
          logicalRepoKey: extracted.logicalRepoKey,
          path: extracted.path,
          command: extracted.command,
        });
      } catch (err) {
        const reason = err instanceof AppError ? err.code : 'STANDING_GRANT_DENIED';
        const message =
          err instanceof AppError ? err.message : 'Standing grant verification failed';
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message,
          details: { reason },
        });
      }
    }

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
      cancelled: this.registry.cancelRpc(deviceId, rpcId, reason),
      rpcId,
    };
  }

  /**
   * Handle outbound WebSocket device tunnel connection (`WSS /api/v1/devices/tunnel`).
   */
  handleTunnelConnection(socket: WebSocket, req: IncomingMessage): void {
    let authenticatedDeviceId: string | null = null;
    let goingOfflineNotified = false;
    let disconnectHandled = false;
    let handshakeTimer: ReturnType<typeof setTimeout> | null = null;
    let preAuthBytes = 0;
    const rawTcpSocket = req.socket;
    const maxPreAuthBytes = this.config.wsPreAuthMaxBytes;

    const onPreAuthData = (chunk: Buffer | string) => {
      if (authenticatedDeviceId) return;
      preAuthBytes += typeof chunk === 'string' ? Buffer.byteLength(chunk, 'utf8') : chunk.length;
      if (preAuthBytes > maxPreAuthBytes) {
        cleanupPreAuthListener();
        clearHandshakeTimer();
        try {
          socket.terminate();
        } catch {
          // Ignore terminate error on broken socket
        }
        try {
          rawTcpSocket?.destroy();
        } catch {
          // Ignore destroy error on underlying TCP socket
        }
      }
    };

    const cleanupPreAuthListener = () => {
      rawTcpSocket?.off?.('data', onPreAuthData);
    };

    const clearHandshakeTimer = () => {
      if (handshakeTimer) {
        clearTimeout(handshakeTimer);
        handshakeTimer = null;
      }
    };

    const handleDisconnect = (code?: number) => {
      clearHandshakeTimer();
      cleanupPreAuthListener();
      if (disconnectHandled) return;
      disconnectHandled = true;
      if (authenticatedDeviceId) {
        const existingConn = this.registry.getConnection(authenticatedDeviceId);
        const wasCurrent = existingConn?.socket === socket;
        this.registry.unregisterConnection(authenticatedDeviceId, socket);
        if (wasCurrent && existingConn) {
          this.accountRemote.onDeviceDisconnected(authenticatedDeviceId);
          if (!goingOfflineNotified && code !== 4003) {
            this.liveShare?.handleUnexpectedDisconnect({
              ownerUserId: existingConn.ownerUserId,
              spaceId: existingConn.spaceId,
              deviceId: authenticatedDeviceId,
              machineId: existingConn.machineId ?? undefined,
            });
          }
          if (!goingOfflineNotified) {
            const row = this.db
              .select()
              .from(devices)
              .where(eq(devices.id, authenticatedDeviceId))
              .get();
            if (row && row.revokedAtMs === null) {
              this.emitDevicesUpdated(row.ownerUserId, {
                spaceId: row.spaceId,
                action: 'offline',
                device: this.toPublicView(row),
              });
            }
          }
        }
      }
    };

    // Bind socket error listener synchronously before any early return, close, or frame handling
    socket.on('error', (err) => {
      console.warn(
        JSON.stringify({
          level: 'warn',
          event: 'device_tunnel_socket_error',
          deviceId: authenticatedDeviceId,
          code: (err as NodeJS.ErrnoException)?.code,
          message: err instanceof Error ? err.message : String(err),
        }),
      );
      handleDisconnect();
      try {
        if (socket.readyState === 0 || socket.readyState === 1) {
          socket.terminate();
        }
      } catch {
        // Ignore terminate error on broken socket
      }
    });

    rawTcpSocket?.on?.('data', onPreAuthData);

    if (hasForbiddenTokenInQuery(req.url || '/')) {
      cleanupPreAuthListener();
      socket.close(4001, 'JWT_IN_QUERY_FORBIDDEN');
      return;
    }

    const headerDeviceId =
      typeof req.headers['x-wisle-device-id'] === 'string'
        ? req.headers['x-wisle-device-id'].trim()
        : undefined;
    const authHeader =
      typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    const headerSecretMatch = /^Device\s+(.+)$/i.exec(authHeader);
    const headerSecret = headerSecretMatch?.[1]?.trim();

    handshakeTimer = setTimeout(() => {
      if (!authenticatedDeviceId) {
        socket.close(4001, 'HANDSHAKE_TIMEOUT');
      }
    }, 5000);

    socket.on('message', (rawData) => {
      const rawByteLength = Buffer.isBuffer(rawData)
        ? rawData.length
        : Array.isArray(rawData)
          ? rawData.reduce((sum, buf) => sum + buf.length, 0)
          : rawData.byteLength;
      if (!authenticatedDeviceId && rawByteLength > maxPreAuthBytes) {
        cleanupPreAuthListener();
        clearHandshakeTimer();
        try {
          socket.terminate();
        } catch {
          // Ignore terminate error
        }
        return;
      }
      const rawText = rawData.toString('utf8');
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawText);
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
        const hasEd25519Proof = Boolean(hello.challengeId && hello.signature);

        if (!deviceId || (!deviceSecret && !hasEd25519Proof)) {
          socket.close(4001, 'UNAUTHORIZED');
          return;
        }

        const row = this.db.select().from(devices).where(eq(devices.id, deviceId)).get();
        if (!row) {
          socket.send(
            JSON.stringify({
              type: 'device.hello_error',
              code: 'DEVICE_NOT_FOUND',
              message: `Device ${deviceId} not found`,
            }),
          );
          socket.close(4004, 'DEVICE_NOT_FOUND');
          return;
        }
        if (row.revokedAtMs !== null) {
          const revokeCloseReason = formatRevokeCloseReason(row.tombstoneReason ?? 'revoked');
          socket.send(
            JSON.stringify({
              type: 'device.hello_error',
              code: 'DEVICE_REVOKED',
              message: 'Device has been revoked',
            }),
          );
          socket.close(4003, revokeCloseReason);
          return;
        }

        if (hasEd25519Proof && hello.challengeId && hello.signature) {
          try {
            this.verifyDeviceChallengeSignature(deviceId, hello.challengeId, hello.signature);
          } catch (err) {
            socket.send(
              JSON.stringify({
                type: 'device.hello_error',
                code: 'DEVICE_CHALLENGE_INVALID',
                message: err instanceof Error ? err.message : 'Invalid Ed25519 challenge signature',
              }),
            );
            socket.close(4001, 'UNAUTHORIZED');
            return;
          }
        } else if (deviceSecret) {
          const candidateHash = Buffer.from(sha256Hex(deviceSecret), 'utf8');
          const expectedHash = Buffer.from(row.secretHash, 'utf8');
          if (
            candidateHash.length !== expectedHash.length ||
            !timingSafeEqual(candidateHash, expectedHash)
          ) {
            socket.send(
              JSON.stringify({
                type: 'device.hello_error',
                code: 'UNAUTHORIZED',
                message: 'Invalid device credentials',
              }),
            );
            socket.close(4001, 'UNAUTHORIZED');
            return;
          }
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

        clearHandshakeTimer();
        cleanupPreAuthListener();
        authenticatedDeviceId = row.id;

        const now = this.now();
        const sealIntact = hello.sealIntact ?? true;
        const trustMode: DeviceTrustMode = sealIntact ? (hello.trustMode ?? 'enforce') : 'enforce';
        const effectiveMachineId =
          hello.machineId && isValidMachineId(hello.machineId.trim())
            ? hello.machineId.trim()
            : row.machineId ?? null;
        const effectiveHostname = hello.hostname?.trim() || row.hostname || row.name;
        const effectiveAlias = hello.alias?.trim() ?? row.alias ?? null;
        const shareCapabilities = parseShareCapabilitiesJson(row.shareCapabilitiesJson);

        this.db
          .update(devices)
          .set({
            clientVersion: hello.clientVersion,
            protocolVersion: hello.protocolVersion,
            trustMode,
            sealIntact,
            machineId: effectiveMachineId,
            hostname: effectiveHostname,
            alias: effectiveAlias,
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
          machineId: effectiveMachineId,
          cloudShareEnabled: Boolean(row.cloudShareEnabled),
          shareCapabilities,
          hostName: effectiveHostname,
          platform: row.platform,
        });

        if (effectiveMachineId) {
          this.liveShare?.cancelOfflineGrace(row.ownerUserId, effectiveMachineId);
        }

        const ownerUser = this.identity.getUserById(row.ownerUserId);
        socket.send(
          JSON.stringify({
            type: 'device.hello_ack',
            deviceId: row.id,
            spaceId: row.spaceId,
            protocolVersion: this.config.protocolVersion,
            serverId: this.config.serverId,
            heartbeatIntervalMs: this.registry.getHeartbeatIntervalMs(),
            heartbeatTimeoutMs: this.registry.getHeartbeatTimeoutMs(),
            serverTimeMs: now,
            userProfileUpdatedAtMs: ownerUser?.updatedAtMs ?? null,
          }),
        );

        const refreshed = this.db.select().from(devices).where(eq(devices.id, row.id)).get();
        if (refreshed) {
          this.emitDevicesUpdated(refreshed.ownerUserId, {
            spaceId: refreshed.spaceId,
            action: 'online',
            device: this.toPublicView(refreshed),
          });
        }
        return;
      }

      if (typeof parsed === 'object' && parsed && 'type' in parsed &&
        typeof parsed.type === 'string' && parsed.type.startsWith('modelRelay')) {
        this.modelRelay?.handle(authenticatedDeviceId, socket, parsed, rawByteLength);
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
            updatedAtMs: this.now(),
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
      } else if (frame.type === 'device.cloud_share') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket) return;
        const row = this.db.select().from(devices).where(eq(devices.id, authenticatedDeviceId)).get();
        if (!row || row.revokedAtMs !== null) return;

        const candidateMachineId =
          frame.machineId && isValidMachineId(frame.machineId.trim())
            ? frame.machineId.trim()
            : conn.machineId ?? row.machineId ?? null;

        if (frame.enabled) {
          const hubSpaceId = this.resolveVerifiedAccountHubSpaceId(row.ownerUserId);
          if (!hubSpaceId || hubSpaceId !== row.spaceId) return;
          if (!candidateMachineId || !isValidMachineId(candidateMachineId)) return;
        }

        const shareCapabilities = normalizeShareCapabilities(
          frame.shareCapabilities ?? parseShareCapabilitiesJson(row.shareCapabilitiesJson),
        );
        const shareCapabilitiesJson = JSON.stringify(shareCapabilities);
        const now = this.now();

        this.db
          .update(devices)
          .set({
            cloudShareEnabled: frame.enabled,
            machineId: candidateMachineId,
            shareCapabilitiesJson,
            updatedAtMs: now,
          })
          .where(eq(devices.id, row.id))
          .run();

        this.db
          .insert(deviceCloudShareAuditLogs)
          .values({
            id: newId('dcsa'),
            actorUserId: row.ownerUserId,
            spaceId: row.spaceId,
            deviceId: row.id,
            machineId: candidateMachineId,
            enabled: frame.enabled,
            shareCapabilitiesJson,
            createdAtMs: now,
          })
          .run();

        this.registry.updateCloudShareState(
          authenticatedDeviceId,
          {
            enabled: frame.enabled,
            machineId: candidateMachineId,
            shareCapabilities,
          },
          socket,
        );

        if (!frame.enabled) {
          this.liveShare?.evictDevice(authenticatedDeviceId, {
            reason: 'cloud-share-disabled',
            immediate: true,
          });
          if (candidateMachineId) {
            this.liveShare?.evictMachine(row.ownerUserId, candidateMachineId, {
              reason: 'cloud-share-disabled',
              immediate: true,
            });
          }
        }

        const refreshed = this.db.select().from(devices).where(eq(devices.id, row.id)).get();
        if (refreshed) {
          this.emitDevicesUpdated(refreshed.ownerUserId, {
            spaceId: refreshed.spaceId,
            action: 'cloud_share_updated',
            device: this.toPublicView(refreshed),
          });
        }
      } else if (frame.type === 'device.going_offline') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket) return;
        goingOfflineNotified = true;
        const machineId =
          frame.machineId && isValidMachineId(frame.machineId.trim())
            ? frame.machineId.trim()
            : conn.machineId ?? undefined;
        // 0ms immediate Plane A eviction on graceful sleep / suspend (§4.3)
        this.liveShare?.handleGoingOffline({
          ownerUserId: conn.ownerUserId,
          spaceId: conn.spaceId,
          deviceId: authenticatedDeviceId,
          machineId,
          reason: frame.reason ?? 'sleep',
        });
        const row = this.db.select().from(devices).where(eq(devices.id, authenticatedDeviceId)).get();
        if (row) {
          this.emitDevicesUpdated(row.ownerUserId, {
            spaceId: row.spaceId,
            action: 'offline',
            device: { ...this.toPublicView(row), status: 'paired_offline', online: false },
          });
        }
      } else if (frame.type === 'share.catalog_sync') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket || !conn.cloudShareEnabled) return;
        if (!isValidMachineId(frame.machineId)) return;
        if (conn.machineId && conn.machineId !== frame.machineId) return;
        const hubSpaceId = this.resolveVerifiedAccountHubSpaceId(conn.ownerUserId);
        if (!hubSpaceId || hubSpaceId !== conn.spaceId) return;
        // ZERO-PERSISTENCE INVARIANT: strictly ephemeral RAM via LiveShareGateway
        this.liveShare?.syncCatalog(
          {
            ownerUserId: conn.ownerUserId,
            spaceId: conn.spaceId,
            deviceId: authenticatedDeviceId,
            shareCapabilities: conn.shareCapabilities,
          },
          {
            machineId: frame.machineId,
            deviceId: authenticatedDeviceId,
            hostName: frame.hostName?.trim() || conn.hostName || authenticatedDeviceId,
            platform: frame.platform?.trim() || conn.platform || 'unknown',
            scratchCwd: frame.scratchCwd ?? null,
            generatedAtMs: frame.generatedAtMs ?? this.now(),
            truncated: frame.truncated,
            workspaces: (frame.workspaces ?? []) as PeerWorkspaceSummary[],
            sessions: (frame.sessions ?? []) as PeerSessionSummary[],
            bots: (frame.bots ?? []) as PeerBotSummary[],
            pinnedSessionIds: frame.pinnedSessionIds,
            archivedSessionIds: frame.archivedSessionIds,
          },
          rawByteLength,
        );
      } else if (frame.type === 'share.catalog_delta') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket || !conn.cloudShareEnabled) return;
        if (!isValidMachineId(frame.machineId)) return;
        if (conn.machineId && conn.machineId !== frame.machineId) return;
        this.liveShare?.applyCatalogDelta(
          {
            ownerUserId: conn.ownerUserId,
            spaceId: conn.spaceId,
            deviceId: authenticatedDeviceId,
            shareCapabilities: conn.shareCapabilities,
          },
          {
            machineId: frame.machineId,
            deviceId: authenticatedDeviceId,
            hostName: frame.hostName,
            platform: frame.platform,
            scratchCwd: frame.scratchCwd,
            tsMs: frame.tsMs ?? this.now(),
            workspacesUpsert: frame.workspacesUpsert as PeerWorkspaceSummary[] | undefined,
            workspacesRemove: frame.workspacesRemove,
            sessionsUpsert: frame.sessionsUpsert as PeerSessionSummary[] | undefined,
            sessionsRemove: frame.sessionsRemove,
            botsUpsert: frame.botsUpsert as PeerBotSummary[] | undefined,
            botsRemove: frame.botsRemove,
            botsChanged: frame.botsChanged,
            pinnedSessionIds: frame.pinnedSessionIds,
            archivedSessionIds: frame.archivedSessionIds,
          },
        );
      } else if (frame.type === 'share.evict') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket) return;
        if (!isValidMachineId(frame.machineId)) return;
        if (conn.machineId && conn.machineId !== frame.machineId) return;
        this.liveShare?.applyEviction(
          {
            ownerUserId: conn.ownerUserId,
            spaceId: conn.spaceId,
            deviceId: authenticatedDeviceId,
          },
          {
            machineId: frame.machineId,
            workspaceIds: frame.workspaceIds,
            sessionIds: frame.sessionIds,
            botIds: frame.botIds,
          },
        );
      } else if (frame.type === 'bot.events_changed') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket || !conn.cloudShareEnabled) return;
        if (!isValidMachineId(frame.machineId)) return;
        if (conn.machineId && conn.machineId !== frame.machineId) return;
        this.liveShare?.notifyBotEventsChanged(
          conn.ownerUserId,
          conn.spaceId,
          frame.machineId,
          frame.event,
          authenticatedDeviceId,
        );
      } else if (frame.type === 'stream.item') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket) return;
        this.liveShare?.handleTunnelStreamFrame(authenticatedDeviceId, {
          type: 'stream.item',
          streamId: frame.streamId,
          seq: frame.seq ?? 0,
          value: frame.value,
        });
      } else if (frame.type === 'stream.end') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket) return;
        this.liveShare?.handleTunnelStreamFrame(authenticatedDeviceId, {
          type: 'stream.end',
          streamId: frame.streamId,
          reason: frame.reason,
        });
      } else if (frame.type === 'stream.error') {
        const conn = this.registry.getConnection(authenticatedDeviceId);
        if (!conn || conn.socket !== socket) return;
        this.liveShare?.handleTunnelStreamFrame(authenticatedDeviceId, {
          type: 'stream.error',
          streamId: frame.streamId,
          error: frame.error,
        });
      } else if (frame.type === 'rpc.stream') {
        this.registry.handleRpcStream(authenticatedDeviceId, socket, {
          rpcId: frame.rpcId,
          seq: frame.seq,
          channel: frame.channel,
          data: frame.data,
        });
      } else if (frame.type === 'rpc.response') {
        this.registry.handleRpcResponse(authenticatedDeviceId, socket, frame);
      }
    });

    socket.on('close', (code) => {
      this.modelRelay?.disconnect(socket);
      handleDisconnect(code);
    });
  }
}
