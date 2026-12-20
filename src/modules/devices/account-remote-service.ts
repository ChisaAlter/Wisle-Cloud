import { randomBytes } from 'node:crypto';
import { and, desc, eq, inArray, isNull } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import {
  accountRemoteGrants,
  accountRemoteInvitations,
  devices,
  users,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { sha256Hex } from '../auth/crypto.js';
import { newId, type IdentityService } from '../identity/service.js';
import type { DeviceTunnelRegistry } from './registry.js';

const LEASE_TTL_MS = 120_000;
const MAX_LEASES_PER_DEVICE = 64;
const DEFAULT_INVITE_TTL_HOURS = 24;
const MAX_INVITE_TTL_HOURS = 24 * 30;
const MAX_GRANT_EXPIRY_DAYS = 365;
const MAX_ACTIVE_INVITATIONS_PER_OWNER = 50;

export interface AccountRemoteComputerItem {
  deviceId: string;
  name: string;
  platform: string;
  online: boolean;
  available: boolean;
  ownership: 'own' | 'shared';
  ownerUserId: string;
  ownerName: string;
  ownerUsername: string;
  grantId: string | null;
}

export interface AccountRemoteInvitationView {
  id: string;
  ownerUserId: string;
  deviceId: string | null;
  deviceName: string | null;
  targetIdentifier: string | null;
  codeHint: string;
  note: string | null;
  grantExpiresInDays: number | null;
  status: 'pending' | 'accepted' | 'revoked' | 'expired';
  expiresAtMs: number;
  acceptedByUserId: string | null;
  acceptedAtMs: number | null;
  revokedAtMs: number | null;
  createdAtMs: number;
}

export interface AccountRemoteGrantView {
  id: string;
  ownerUserId: string;
  ownerName: string;
  ownerUsername: string;
  granteeUserId: string;
  granteeName: string;
  granteeUsername: string;
  deviceId: string | null;
  deviceName: string | null;
  note: string | null;
  expiresAtMs: number | null;
  lastUsedAtMs: number | null;
  createdAtMs: number;
}

export interface AccountRemoteAccessSnapshot {
  outgoingGrants: AccountRemoteGrantView[];
  incomingGrants: AccountRemoteGrantView[];
  invitations: AccountRemoteInvitationView[];
}

interface TrackedLease {
  deviceId: string;
  leaseId: string;
  actorUserId: string;
  ownerUserId: string;
  accessKind: 'own' | 'grant';
  grantId: string | null;
  expiresAtMs: number;
}

function normalizeInviteCode(raw: string): string {
  return raw.trim();
}

function makeCodeHint(code: string): string {
  if (code.length <= 10) return code;
  return `${code.slice(0, 8)}…${code.slice(-4)}`;
}

function normalizeOptionalString(raw: string | null | undefined, maxLen: number): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return trimmed.slice(0, maxLen);
}

function isGrantActive(
  grant: typeof accountRemoteGrants.$inferSelect,
  now: number,
): boolean {
  if (grant.revokedAtMs !== null) return false;
  if (grant.expiresAtMs !== null && grant.expiresAtMs <= now) return false;
  return true;
}

/**
 * Deep module owning both same-account and cross-account remote computer interconnection:
 * - Lists own + cross-account shared devices with live tunnel availability
 * - Manages single-use invite codes and revocable cross-account grants
 * - Dispatches `account.remote` computer-use RPCs with server-injected actor identity
 * - Tracks per-device lease ownership and propagates instant revocation to host tunnels
 */
export class AccountRemoteService {
  private readonly now: () => number;
  private readonly leasesByDevice = new Map<string, Map<string, TrackedLease>>();

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly registry: DeviceTunnelRegistry,
    options: { now?: () => number } = {},
  ) {
    this.now = options.now ?? (() => Date.now());
  }

  private sweepExpiredLeases(deviceId?: string): void {
    const now = this.now();
    const targets = deviceId
      ? [[deviceId, this.leasesByDevice.get(deviceId)] as const]
      : Array.from(this.leasesByDevice.entries());
    for (const [id, map] of targets) {
      if (!map) continue;
      for (const [leaseId, entry] of map.entries()) {
        if (entry.expiresAtMs <= now) {
          map.delete(leaseId);
        }
      }
      if (map.size === 0) {
        this.leasesByDevice.delete(id);
      }
    }
  }

  private clearLeasesForDevice(deviceId: string): void {
    this.leasesByDevice.delete(deviceId);
  }

  onDeviceStateChanged(deviceId: string, enabled: boolean): void {
    if (!enabled) {
      this.clearLeasesForDevice(deviceId);
    }
  }

  onDeviceDisconnected(deviceId: string): void {
    this.clearLeasesForDevice(deviceId);
  }

  private loadUsersMap(userIds: string[]): Map<string, typeof users.$inferSelect> {
    const unique = Array.from(new Set(userIds.filter(Boolean)));
    const map = new Map<string, typeof users.$inferSelect>();
    if (unique.length === 0) return map;
    const rows = this.db.select().from(users).where(inArray(users.id, unique)).all();
    for (const row of rows) {
      map.set(row.id, row);
    }
    return map;
  }

  private loadDevicesMap(deviceIds: string[]): Map<string, typeof devices.$inferSelect> {
    const unique = Array.from(new Set(deviceIds.filter(Boolean)));
    const map = new Map<string, typeof devices.$inferSelect>();
    if (unique.length === 0) return map;
    const rows = this.db.select().from(devices).where(inArray(devices.id, unique)).all();
    for (const row of rows) {
      map.set(row.id, row);
    }
    return map;
  }

  private findActiveGrantForDevice(
    actorUserId: string,
    device: typeof devices.$inferSelect,
    now: number,
  ): typeof accountRemoteGrants.$inferSelect | null {
    const rows = this.db
      .select()
      .from(accountRemoteGrants)
      .where(
        and(
          eq(accountRemoteGrants.ownerUserId, device.ownerUserId),
          eq(accountRemoteGrants.granteeUserId, actorUserId),
          isNull(accountRemoteGrants.revokedAtMs),
        ),
      )
      .all();

    let accountWideMatch: typeof accountRemoteGrants.$inferSelect | null = null;
    for (const grant of rows) {
      if (!isGrantActive(grant, now)) continue;
      if (grant.deviceId === device.id) {
        return grant;
      }
      if (grant.deviceId === null && !accountWideMatch) {
        accountWideMatch = grant;
      }
    }
    return accountWideMatch;
  }

  listAccountRemoteComputers(actorUserId: string): AccountRemoteComputerItem[] {
    const now = this.now();
    const ownDevices = this.db
      .select()
      .from(devices)
      .where(and(eq(devices.ownerUserId, actorUserId), isNull(devices.revokedAtMs)))
      .orderBy(desc(devices.updatedAtMs))
      .all();

    const incomingGrants = this.db
      .select()
      .from(accountRemoteGrants)
      .where(
        and(
          eq(accountRemoteGrants.granteeUserId, actorUserId),
          isNull(accountRemoteGrants.revokedAtMs),
        ),
      )
      .orderBy(desc(accountRemoteGrants.createdAtMs))
      .all()
      .filter((grant) => isGrantActive(grant, now) && grant.ownerUserId !== actorUserId);

    const grantedOwnerIds = Array.from(new Set(incomingGrants.map((g) => g.ownerUserId)));
    const sharedCandidates =
      grantedOwnerIds.length > 0
        ? this.db
            .select()
            .from(devices)
            .where(and(inArray(devices.ownerUserId, grantedOwnerIds), isNull(devices.revokedAtMs)))
            .orderBy(desc(devices.updatedAtMs))
            .all()
        : [];

    const userMap = this.loadUsersMap([actorUserId, ...grantedOwnerIds]);
    const actorUser = userMap.get(actorUserId);

    const items: AccountRemoteComputerItem[] = [];
    const seenDeviceIds = new Set<string>();

    for (const row of ownDevices) {
      seenDeviceIds.add(row.id);
      const online = this.registry.getOnlineState(row.id) !== null;
      const available = online && this.registry.isAccountRemoteEnabled(row.id);
      items.push({
        deviceId: row.id,
        name: row.name,
        platform: row.platform,
        online,
        available,
        ownership: 'own',
        ownerUserId: row.ownerUserId,
        ownerName: actorUser?.displayName || actorUser?.username || 'You',
        ownerUsername: actorUser?.username || '',
        grantId: null,
      });
    }

    for (const row of sharedCandidates) {
      if (seenDeviceIds.has(row.id)) continue;
      const matchingGrant =
        incomingGrants.find((g) => g.ownerUserId === row.ownerUserId && g.deviceId === row.id) ??
        incomingGrants.find((g) => g.ownerUserId === row.ownerUserId && g.deviceId === null);
      if (!matchingGrant) continue;
      seenDeviceIds.add(row.id);
      const owner = userMap.get(row.ownerUserId);
      const online = this.registry.getOnlineState(row.id) !== null;
      const available = online && this.registry.isAccountRemoteEnabled(row.id);
      items.push({
        deviceId: row.id,
        name: row.name,
        platform: row.platform,
        online,
        available,
        ownership: 'shared',
        ownerUserId: row.ownerUserId,
        ownerName: owner?.displayName || owner?.username || row.ownerUserId,
        ownerUsername: owner?.username || '',
        grantId: matchingGrant.id,
      });
    }

    return items;
  }

  async dispatchAccountRemoteAction(input: {
    actorUserId: string;
    deviceId: string;
    action: 'open' | 'renew' | 'close';
    leaseId: string;
    publicKey?: string;
    signal?: AbortSignal;
  }): Promise<unknown> {
    const now = this.now();
    this.sweepExpiredLeases(input.deviceId);

    const deviceRow = this.db.select().from(devices).where(eq(devices.id, input.deviceId)).get();
    if (!deviceRow) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: `Device ${input.deviceId} not found`,
      });
    }
    if (deviceRow.revokedAtMs !== null) {
      throw new AppError({
        code: 'DEVICE_REVOKED',
        status: 403,
        message: `Device ${input.deviceId} has been revoked`,
      });
    }

    const isOwner = deviceRow.ownerUserId === input.actorUserId;
    let activeGrant: typeof accountRemoteGrants.$inferSelect | null = null;
    if (!isOwner) {
      activeGrant = this.findActiveGrantForDevice(input.actorUserId, deviceRow, now);
      if (!activeGrant) {
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message: 'Remote access to this computer is not authorized for your account',
        });
      }
    }

    const deviceLeases = this.leasesByDevice.get(deviceRow.id);
    const existingLease = deviceLeases?.get(input.leaseId);

    if (input.action === 'renew' || input.action === 'close') {
      if (existingLease && existingLease.actorUserId !== input.actorUserId) {
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message: 'Lease belongs to a different account',
        });
      }
    } else if (input.action === 'open') {
      if (!this.registry.isAccountRemoteEnabled(deviceRow.id)) {
        throw new AppError({
          code: 'DEVICE_OFFLINE',
          status: 503,
          message: 'Remote sharing is not currently enabled on this computer',
          retryable: true,
        });
      }
      if (existingLease) {
        throw new AppError({
          code: 'CONFLICT',
          status: 409,
          message: 'Remote lease ID is already active',
        });
      }
      if (deviceLeases && deviceLeases.size >= MAX_LEASES_PER_DEVICE) {
        throw new AppError({
          code: 'RATE_LIMITED',
          status: 429,
          message: 'Too many active remote leases on target device',
        });
      }
    }

    const actorUser = this.identity.getUserById(input.actorUserId);
    const accessKind: 'own' | 'grant' = isOwner ? 'own' : 'grant';
    const params: Record<string, unknown> = {
      action: input.action,
      leaseId: input.leaseId,
      accessKind,
      grantId: activeGrant?.id ?? null,
      actorDisplayName: actorUser?.displayName || actorUser?.username || '',
      actorUsername: actorUser?.username || '',
    };
    if (input.action === 'open' && input.publicKey) {
      params.publicKey = input.publicKey;
    }

    const result = await this.registry.dispatchRpc({
      deviceId: deviceRow.id,
      spaceId: deviceRow.spaceId,
      actorUserId: input.actorUserId,
      executionOwnerId: deviceRow.ownerUserId,
      permissionTier: 'computer-use',
      method: 'account.remote',
      params,
      timeoutMs: input.action === 'open' ? 65_000 : 12_000,
      standingGrantId: null,
      signal: input.signal,
    });

    const completedAt = this.now();
    if (input.action === 'open') {
      let map = this.leasesByDevice.get(deviceRow.id);
      if (!map) {
        map = new Map();
        this.leasesByDevice.set(deviceRow.id, map);
      }
      map.set(input.leaseId, {
        deviceId: deviceRow.id,
        leaseId: input.leaseId,
        actorUserId: input.actorUserId,
        ownerUserId: deviceRow.ownerUserId,
        accessKind,
        grantId: activeGrant?.id ?? null,
        expiresAtMs: completedAt + LEASE_TTL_MS,
      });
      if (activeGrant) {
        this.db
          .update(accountRemoteGrants)
          .set({ lastUsedAtMs: completedAt, updatedAtMs: completedAt })
          .where(eq(accountRemoteGrants.id, activeGrant.id))
          .run();
      }
    } else if (input.action === 'renew') {
      const tracked = this.leasesByDevice.get(deviceRow.id)?.get(input.leaseId);
      if (tracked && tracked.actorUserId === input.actorUserId) {
        tracked.expiresAtMs = completedAt + LEASE_TTL_MS;
      }
      if (activeGrant) {
        this.db
          .update(accountRemoteGrants)
          .set({ lastUsedAtMs: completedAt, updatedAtMs: completedAt })
          .where(eq(accountRemoteGrants.id, activeGrant.id))
          .run();
      }
    } else if (input.action === 'close') {
      const map = this.leasesByDevice.get(deviceRow.id);
      if (map) {
        map.delete(input.leaseId);
        if (map.size === 0) {
          this.leasesByDevice.delete(deviceRow.id);
        }
      }
    }

    return result;
  }

  listAccess(actorUserId: string): AccountRemoteAccessSnapshot {
    const now = this.now();
    const outgoingRows = this.db
      .select()
      .from(accountRemoteGrants)
      .where(
        and(
          eq(accountRemoteGrants.ownerUserId, actorUserId),
          isNull(accountRemoteGrants.revokedAtMs),
        ),
      )
      .orderBy(desc(accountRemoteGrants.createdAtMs))
      .all()
      .filter((row) => isGrantActive(row, now));

    const incomingRows = this.db
      .select()
      .from(accountRemoteGrants)
      .where(
        and(
          eq(accountRemoteGrants.granteeUserId, actorUserId),
          isNull(accountRemoteGrants.revokedAtMs),
        ),
      )
      .orderBy(desc(accountRemoteGrants.createdAtMs))
      .all()
      .filter((row) => isGrantActive(row, now));

    const invitationRows = this.db
      .select()
      .from(accountRemoteInvitations)
      .where(eq(accountRemoteInvitations.ownerUserId, actorUserId))
      .orderBy(desc(accountRemoteInvitations.createdAtMs))
      .all()
      .filter((row) => row.status === 'pending' && row.expiresAtMs > now);

    const userIds: string[] = [actorUserId];
    const deviceIds: string[] = [];
    for (const row of [...outgoingRows, ...incomingRows]) {
      userIds.push(row.ownerUserId, row.granteeUserId);
      if (row.deviceId) deviceIds.push(row.deviceId);
    }
    for (const inv of invitationRows) {
      if (inv.deviceId) deviceIds.push(inv.deviceId);
    }

    const userMap = this.loadUsersMap(userIds);
    const deviceMap = this.loadDevicesMap(deviceIds);

    const mapGrant = (row: typeof accountRemoteGrants.$inferSelect): AccountRemoteGrantView => {
      const owner = userMap.get(row.ownerUserId);
      const grantee = userMap.get(row.granteeUserId);
      const dev = row.deviceId ? deviceMap.get(row.deviceId) : undefined;
      return {
        id: row.id,
        ownerUserId: row.ownerUserId,
        ownerName: owner?.displayName || owner?.username || row.ownerUserId,
        ownerUsername: owner?.username || '',
        granteeUserId: row.granteeUserId,
        granteeName: grantee?.displayName || grantee?.username || row.granteeUserId,
        granteeUsername: grantee?.username || '',
        deviceId: row.deviceId ?? null,
        deviceName: dev?.name ?? null,
        note: row.note ?? null,
        expiresAtMs: row.expiresAtMs ?? null,
        lastUsedAtMs: row.lastUsedAtMs ?? null,
        createdAtMs: row.createdAtMs,
      };
    };

    const invitations: AccountRemoteInvitationView[] = invitationRows.map((row) => {
      const dev = row.deviceId ? deviceMap.get(row.deviceId) : undefined;
      const derivedStatus: AccountRemoteInvitationView['status'] =
        row.status === 'pending' && row.expiresAtMs <= now
          ? 'expired'
          : (row.status as AccountRemoteInvitationView['status']);
      return {
        id: row.id,
        ownerUserId: row.ownerUserId,
        deviceId: row.deviceId ?? null,
        deviceName: dev?.name ?? null,
        targetIdentifier: row.targetIdentifier ?? null,
        codeHint: row.codeHint,
        note: row.note ?? null,
        grantExpiresInDays: row.grantExpiresInDays ?? null,
        status: derivedStatus,
        expiresAtMs: row.expiresAtMs,
        acceptedByUserId: row.acceptedByUserId ?? null,
        acceptedAtMs: row.acceptedAtMs ?? null,
        revokedAtMs: row.revokedAtMs ?? null,
        createdAtMs: row.createdAtMs,
      };
    });

    return {
      outgoingGrants: outgoingRows.map(mapGrant),
      incomingGrants: incomingRows.map(mapGrant),
      invitations,
    };
  }

  createInvitation(
    ownerUserId: string,
    input: {
      deviceId?: string | null;
      targetIdentifier?: string | null;
      note?: string | null;
      expiresInHours?: number;
      grantExpiresInDays?: number | null;
    } = {},
  ): { invitation: AccountRemoteInvitationView; code: string } {
    const now = this.now();
    let deviceId: string | null = null;
    let deviceName: string | null = null;
    if (input.deviceId && input.deviceId.trim()) {
      const dev = this.db
        .select()
        .from(devices)
        .where(eq(devices.id, input.deviceId.trim()))
        .get();
      if (!dev || dev.revokedAtMs !== null) {
        throw new AppError({
          code: 'DEVICE_NOT_FOUND',
          status: 404,
          message: 'Target computer not found or already revoked',
        });
      }
      if (dev.ownerUserId !== ownerUserId) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: 'Only the device owner can create remote invitations for this computer',
        });
      }
      deviceId = dev.id;
      deviceName = dev.name;
    }

    const activeCount = this.db
      .select({ id: accountRemoteInvitations.id, expiresAtMs: accountRemoteInvitations.expiresAtMs })
      .from(accountRemoteInvitations)
      .where(
        and(
          eq(accountRemoteInvitations.ownerUserId, ownerUserId),
          eq(accountRemoteInvitations.status, 'pending'),
        ),
      )
      .all()
      .filter((row) => row.expiresAtMs > now).length;

    if (activeCount >= MAX_ACTIVE_INVITATIONS_PER_OWNER) {
      throw new AppError({
        code: 'RATE_LIMITED',
        status: 429,
        message: 'Too many active remote invitations; revoke unused invitations first',
      });
    }

    const ttlHours = Math.max(
      1,
      Math.min(MAX_INVITE_TTL_HOURS, Math.trunc(input.expiresInHours ?? DEFAULT_INVITE_TTL_HOURS)),
    );
    const grantExpiresInDays =
      input.grantExpiresInDays === null || input.grantExpiresInDays === undefined
        ? null
        : Math.max(1, Math.min(MAX_GRANT_EXPIRY_DAYS, Math.trunc(input.grantExpiresInDays)));
    const targetIdentifier = normalizeOptionalString(input.targetIdentifier, 160)?.toLowerCase() ?? null;
    const note = normalizeOptionalString(input.note, 200);

    const code = `wri_${randomBytes(20).toString('base64url')}`;
    const codeHash = sha256Hex(code);
    const codeHint = makeCodeHint(code);
    const id = newId('arinv');
    const expiresAtMs = now + ttlHours * 3_600_000;

    this.db
      .insert(accountRemoteInvitations)
      .values({
        id,
        ownerUserId,
        deviceId,
        targetIdentifier,
        codeHash,
        codeHint,
        note,
        grantExpiresInDays,
        status: 'pending',
        expiresAtMs,
        acceptedByUserId: null,
        acceptedAtMs: null,
        revokedAtMs: null,
        createdAtMs: now,
        updatedAtMs: now,
      })
      .run();

    return {
      code,
      invitation: {
        id,
        ownerUserId,
        deviceId,
        deviceName,
        targetIdentifier,
        codeHint,
        note,
        grantExpiresInDays,
        status: 'pending',
        expiresAtMs,
        acceptedByUserId: null,
        acceptedAtMs: null,
        revokedAtMs: null,
        createdAtMs: now,
      },
    };
  }

  revokeInvitation(ownerUserId: string, invitationId: string): { revoked: boolean; id: string } {
    const row = this.db
      .select()
      .from(accountRemoteInvitations)
      .where(eq(accountRemoteInvitations.id, invitationId))
      .get();
    if (!row) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: 'Invitation not found',
      });
    }
    if (row.ownerUserId !== ownerUserId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Only the invitation owner can revoke it',
      });
    }
    if (row.status !== 'pending') {
      return { revoked: false, id: row.id };
    }
    const now = this.now();
    this.db
      .update(accountRemoteInvitations)
      .set({
        status: 'revoked',
        revokedAtMs: now,
        updatedAtMs: now,
      })
      .where(and(eq(accountRemoteInvitations.id, row.id), eq(accountRemoteInvitations.status, 'pending')))
      .run();
    return { revoked: true, id: row.id };
  }

  acceptInvitation(
    actorUserId: string,
    rawCode: string,
  ): { grant: AccountRemoteGrantView } {
    const code = normalizeInviteCode(rawCode);
    if (!code || code.length < 8 || code.length > 200) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid invitation code',
      });
    }
    const codeHash = sha256Hex(code);
    const now = this.now();
    const actorUser = this.identity.getUserById(actorUserId);
    if (!actorUser) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Authenticated user not found',
      });
    }

    const grantId = this.db.transaction((tx) => {
      const inv = tx
        .select()
        .from(accountRemoteInvitations)
        .where(eq(accountRemoteInvitations.codeHash, codeHash))
        .get();
      if (!inv || inv.status !== 'pending' || inv.expiresAtMs <= now) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 404,
          message: 'Invitation code is invalid, already used, or expired',
        });
      }
      if (inv.ownerUserId === actorUserId) {
        throw new AppError({
          code: 'CONFLICT',
          status: 409,
          message: 'You cannot accept your own remote invitation; your own devices already sync automatically',
        });
      }
      if (inv.targetIdentifier) {
        const expected = inv.targetIdentifier.trim().toLowerCase();
        const actorMatches = expected.includes('@')
          ? actorUser.email.trim().toLowerCase() === expected
          : actorUser.username.trim().toLowerCase() === expected;
        if (!actorMatches) {
          throw new AppError({
            code: 'AUTH_FORBIDDEN',
            status: 403,
            message: 'This invitation code is restricted to a different account',
          });
        }
      }

      if (inv.deviceId) {
        const dev = tx.select().from(devices).where(eq(devices.id, inv.deviceId)).get();
        if (!dev || dev.revokedAtMs !== null) {
          throw new AppError({
            code: 'DEVICE_NOT_FOUND',
            status: 404,
            message: 'The shared computer is no longer available',
          });
        }
      }

      // Atomic CAS claim on invitation status
      const claimed = tx
        .update(accountRemoteInvitations)
        .set({
          status: 'accepted',
          acceptedByUserId: actorUserId,
          acceptedAtMs: now,
          updatedAtMs: now,
        })
        .where(
          and(
            eq(accountRemoteInvitations.id, inv.id),
            eq(accountRemoteInvitations.status, 'pending'),
          ),
        )
        .run();

      if (!claimed.changes) {
        throw new AppError({
          code: 'CONFLICT',
          status: 409,
          message: 'Invitation code has already been redeemed',
        });
      }

      const grantExpiresAtMs =
        inv.grantExpiresInDays !== null && inv.grantExpiresInDays > 0
          ? now + inv.grantExpiresInDays * 86_400_000
          : null;

      // Reuse/update an existing active grant for the exact same (owner, grantee, device) tuple
      const existingGrants = tx
        .select()
        .from(accountRemoteGrants)
        .where(
          and(
            eq(accountRemoteGrants.ownerUserId, inv.ownerUserId),
            eq(accountRemoteGrants.granteeUserId, actorUserId),
            isNull(accountRemoteGrants.revokedAtMs),
          ),
        )
        .all();
      const sameScope = existingGrants.find(
        (g) => (g.deviceId ?? null) === (inv.deviceId ?? null) && isGrantActive(g, now),
      );

      if (sameScope) {
        tx.update(accountRemoteGrants)
          .set({
            invitationId: inv.id,
            note: inv.note ?? sameScope.note,
            expiresAtMs: grantExpiresAtMs,
            updatedAtMs: now,
          })
          .where(eq(accountRemoteGrants.id, sameScope.id))
          .run();
        return sameScope.id;
      }

      const newGrantId = newId('argrt');
      tx.insert(accountRemoteGrants)
        .values({
          id: newGrantId,
          ownerUserId: inv.ownerUserId,
          granteeUserId: actorUserId,
          deviceId: inv.deviceId ?? null,
          invitationId: inv.id,
          note: inv.note ?? null,
          expiresAtMs: grantExpiresAtMs,
          revokedAtMs: null,
          revokedReason: null,
          lastUsedAtMs: null,
          createdAtMs: now,
          updatedAtMs: now,
        })
        .run();
      return newGrantId;
    });

    const created = this.db
      .select()
      .from(accountRemoteGrants)
      .where(eq(accountRemoteGrants.id, grantId))
      .get()!;
    const userMap = this.loadUsersMap([created.ownerUserId, created.granteeUserId]);
    const dev = created.deviceId
      ? this.db.select().from(devices).where(eq(devices.id, created.deviceId)).get()
      : undefined;
    const owner = userMap.get(created.ownerUserId);
    const grantee = userMap.get(created.granteeUserId);

    return {
      grant: {
        id: created.id,
        ownerUserId: created.ownerUserId,
        ownerName: owner?.displayName || owner?.username || created.ownerUserId,
        ownerUsername: owner?.username || '',
        granteeUserId: created.granteeUserId,
        granteeName: grantee?.displayName || grantee?.username || created.granteeUserId,
        granteeUsername: grantee?.username || '',
        deviceId: created.deviceId ?? null,
        deviceName: dev?.name ?? null,
        note: created.note ?? null,
        expiresAtMs: created.expiresAtMs ?? null,
        lastUsedAtMs: created.lastUsedAtMs ?? null,
        createdAtMs: created.createdAtMs,
      },
    };
  }

  revokeGrant(
    actorUserId: string,
    grantId: string,
    reason = 'Revoked by user',
  ): { revoked: boolean; id: string; notifiedDevices: number; closedLeases: number } {
    const row = this.db
      .select()
      .from(accountRemoteGrants)
      .where(eq(accountRemoteGrants.id, grantId))
      .get();
    if (!row) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: 'Remote access grant not found',
      });
    }
    if (row.ownerUserId !== actorUserId && row.granteeUserId !== actorUserId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'You are not permitted to revoke this remote access grant',
      });
    }

    const now = this.now();
    if (row.revokedAtMs === null) {
      this.db
        .update(accountRemoteGrants)
        .set({
          revokedAtMs: now,
          revokedReason: reason.slice(0, 200),
          updatedAtMs: now,
        })
        .where(eq(accountRemoteGrants.id, row.id))
        .run();
    }

    const affectedDeviceIds = row.deviceId
      ? [row.deviceId]
      : this.db
          .select({ id: devices.id })
          .from(devices)
          .where(and(eq(devices.ownerUserId, row.ownerUserId), isNull(devices.revokedAtMs)))
          .all()
          .map((d) => d.id);

    let notifiedDevices = 0;
    let closedLeases = 0;
    for (const devId of affectedDeviceIds) {
      this.registry.cancelRpcsForActor(devId, row.granteeUserId, 'REMOTE_GRANT_REVOKED');
      const leaseIds: string[] = [];
      const devLeases = this.leasesByDevice.get(devId);
      if (devLeases) {
        for (const [leaseId, lease] of Array.from(devLeases.entries())) {
          if (
            lease.actorUserId === row.granteeUserId &&
            (lease.grantId === row.id || row.deviceId === null || lease.deviceId === row.deviceId)
          ) {
            leaseIds.push(leaseId);
            devLeases.delete(leaseId);
            closedLeases += 1;
          }
        }
        if (devLeases.size === 0) {
          this.leasesByDevice.delete(devId);
        }
      }

      const pushed = this.registry.sendFrameToDevice(devId, {
        type: 'device.account_remote_revoked',
        grantId: row.id,
        granteeUserId: row.granteeUserId,
        leaseIds,
        tsMs: now,
      });
      if (pushed) notifiedDevices += 1;
    }

    return {
      revoked: true,
      id: row.id,
      notifiedDevices,
      closedLeases,
    };
  }
}
