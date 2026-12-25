import { randomUUID } from 'node:crypto';
import type { WebSocket } from 'ws';
import { AppError, type ErrorCode } from '../../shared/errors.js';
import type { CredentialRevokedEventPayload } from '../live-share/types.js';
import type { DeviceTrustMode, PermissionTier } from './version-gate.js';

export type DeviceOnlineState = 'online_idle' | 'busy';

export interface ActiveDeviceConnection {
  deviceId: string;
  spaceId: string;
  ownerUserId: string;
  clientVersion: string;
  trustMode: DeviceTrustMode;
  sealIntact: boolean;
  socket: WebSocket;
  connectedAtMs: number;
  lastHeartbeatMs: number;
  activeJobs: number;
  accountRemoteEnabled?: boolean;
  machineId?: string | null;
  cloudShareEnabled?: boolean;
  shareCapabilities?: string[];
  hostName?: string;
  platform?: string;
}

export interface RpcStreamFrame {
  rpcId: string;
  seq: number;
  channel: string;
  data: string;
}

export interface ActiveRpcInfo {
  rpcId: string;
  deviceId: string;
  spaceId: string;
  actorUserId: string;
  method: string;
  startedAtMs: number;
}

interface PendingRpc {
  rpcId: string;
  deviceId: string;
  socket: WebSocket;
  spaceId: string;
  actorUserId: string;
  method: string;
  startedAtMs: number;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  onStream?: (frame: RpcStreamFrame) => void;
  cleanupAbort?: () => void;
  timer: ReturnType<typeof setTimeout>;
}

function mapDeviceRpcErrorCode(rawCode?: string): { code: ErrorCode; status: number } {
  switch (rawCode) {
    case 'DEVICE_TRUST_DENIED':
      return { code: 'DEVICE_TRUST_DENIED', status: 403 };
    case 'VALIDATION_ERROR':
      return { code: 'VALIDATION_ERROR', status: 400 };
    case 'HANDOFF_NOT_FOUND':
      return { code: 'HANDOFF_NOT_FOUND', status: 404 };
    case 'NOT_FOUND':
      return { code: 'NOT_FOUND', status: 404 };
    case 'UNAUTHORIZED':
      return { code: 'UNAUTHORIZED', status: 401 };
    case 'FORBIDDEN':
      return { code: 'FORBIDDEN', status: 403 };
    case 'CONFLICT':
      return { code: 'CONFLICT', status: 409 };
    case 'RATE_LIMITED':
      return { code: 'RATE_LIMITED', status: 429 };
    case 'RUNTIME_UNAVAILABLE':
      return { code: 'RUNTIME_UNAVAILABLE', status: 503 };
    case 'DEVICE_OFFLINE':
      return { code: 'DEVICE_OFFLINE', status: 503 };
    case 'DEVICE_REVOKED':
      return { code: 'DEVICE_REVOKED', status: 403 };
    case 'DEVICE_RPC_CANCELLED':
      return { code: 'DEVICE_RPC_CANCELLED', status: 409 };
    case 'DEVICE_MISMATCH':
      return { code: 'DEVICE_MISMATCH', status: 403 };
    case 'SPACE_MISMATCH':
      return { code: 'SPACE_MISMATCH', status: 403 };
    case 'peer/offline':
      return { code: 'peer/offline', status: 503 };
    case 'PEER_OFFLINE':
      return { code: 'PEER_OFFLINE', status: 503 };
    case 'CLOUD_SHARE_DISABLED':
      return { code: 'CLOUD_SHARE_DISABLED', status: 403 };
    case 'CLOUD_SHARE_SPACE_MISMATCH':
      return { code: 'CLOUD_SHARE_SPACE_MISMATCH', status: 403 };
    case 'CLOUD_SHARE_ACTOR_MISMATCH':
      return { code: 'CLOUD_SHARE_ACTOR_MISMATCH', status: 403 };
    case 'EXCLUDED_LOCAL_ONLY':
      return { code: 'EXCLUDED_LOCAL_ONLY', status: 403 };
    case 'SENSITIVE_PATH_BLOCKED':
      return { code: 'SENSITIVE_PATH_BLOCKED', status: 403 };
    case 'DSH_BOTS_METHOD_FORBIDDEN':
      return { code: 'DSH_BOTS_METHOD_FORBIDDEN', status: 403 };
    case 'LIVE_PEER_DELETE_SOURCE_ONLY':
      return { code: 'LIVE_PEER_DELETE_SOURCE_ONLY', status: 403 };
    case 'STREAM_ENDPOINT_FORBIDDEN':
      return { code: 'STREAM_ENDPOINT_FORBIDDEN', status: 403 };
    case 'STREAM_LIMIT_EXCEEDED':
      return { code: 'STREAM_LIMIT_EXCEEDED', status: 429 };
    case 'BACKPRESSURE_OVERFLOW':
      return { code: 'BACKPRESSURE_OVERFLOW', status: 429 };
    case 'TUNNEL_BACKPRESSURE':
      return { code: 'TUNNEL_BACKPRESSURE', status: 429 };
    case 'TUNNEL_NOT_READY':
      return { code: 'TUNNEL_NOT_READY', status: 503 };
    case 'FILE_TOO_LARGE':
      return { code: 'FILE_TOO_LARGE', status: 413 };
    case 'UNSUPPORTED_MEDIA_TYPE':
      return { code: 'UNSUPPORTED_MEDIA_TYPE', status: 415 };
    default:
      return { code: 'INTERNAL_ERROR', status: 502 };
  }
}

const DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000;
const DEFAULT_HEARTBEAT_TIMEOUT_MS = 90_000;
const DEFAULT_HEARTBEAT_SWEEP_INTERVAL_MS = 30_000;
const DEFAULT_MAX_IN_FLIGHT_RPCS_PER_DEVICE = 32;
const DEFAULT_MAX_GLOBAL_IN_FLIGHT_RPCS = 1024;
const DEFAULT_DROPPED_FRAME_LOG_WINDOW_MS = 10_000;
const MAX_LOGGED_RPC_ID_LEN = 128;

interface DroppedFrameLogState {
  windowStartMs: number;
  suppressedCount: number;
  lastFrameType: 'rpc.stream' | 'rpc.response';
  lastSenderDeviceId: string;
  lastRpcId: string;
  lastReason: string;
}

function truncateRpcIdForLog(rpcId: string): string {
  // Copy the prefix so the retained log state does not reference the original string.
  return rpcId.length > MAX_LOGGED_RPC_ID_LEN
    ? Buffer.from(rpcId.slice(0, MAX_LOGGED_RPC_ID_LEN), 'utf8').toString('utf8')
    : rpcId;
}

export interface DeviceTunnelRegistryOptions {
  heartbeatIntervalMs?: number;
  heartbeatTimeoutMs?: number;
  sweepIntervalMs?: number;
  maxInFlightRpcsPerDevice?: number;
  maxGlobalInFlightRpcs?: number;
  droppedFrameLogWindowMs?: number;
  now?: () => number;
  onStaleDisconnected?: (conn: ActiveDeviceConnection) => void;
}

export class DeviceTunnelRegistry {
  private readonly connections = new Map<string, ActiveDeviceConnection>();
  private readonly pendingRpcsByDevice = new Map<string, Map<string, PendingRpc>>();
  private readonly droppedFrameLogBySocket = new WeakMap<WebSocket, DroppedFrameLogState>();
  private totalPendingRpcs = 0;
  private readonly heartbeatIntervalMs: number;
  private readonly heartbeatTimeoutMs: number;
  private readonly sweepIntervalMs: number;
  private readonly maxInFlightRpcsPerDevice: number;
  private readonly maxGlobalInFlightRpcs: number;
  private readonly droppedFrameLogWindowMs: number;
  private readonly now: () => number;
  private readonly onStaleDisconnected?: (conn: ActiveDeviceConnection) => void;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private pingSeq = 0;

  constructor(opts: DeviceTunnelRegistryOptions = {}) {
    this.heartbeatIntervalMs = opts.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS;
    this.heartbeatTimeoutMs = opts.heartbeatTimeoutMs ?? DEFAULT_HEARTBEAT_TIMEOUT_MS;
    this.sweepIntervalMs =
      opts.sweepIntervalMs ??
      (opts.heartbeatIntervalMs !== undefined &&
      Number.isFinite(opts.heartbeatIntervalMs) &&
      opts.heartbeatIntervalMs > 0
        ? opts.heartbeatIntervalMs
        : DEFAULT_HEARTBEAT_SWEEP_INTERVAL_MS);
    this.maxInFlightRpcsPerDevice =
      opts.maxInFlightRpcsPerDevice !== undefined &&
      Number.isFinite(opts.maxInFlightRpcsPerDevice) &&
      opts.maxInFlightRpcsPerDevice > 0
        ? Math.trunc(opts.maxInFlightRpcsPerDevice)
        : DEFAULT_MAX_IN_FLIGHT_RPCS_PER_DEVICE;
    this.maxGlobalInFlightRpcs =
      opts.maxGlobalInFlightRpcs !== undefined &&
      Number.isFinite(opts.maxGlobalInFlightRpcs) &&
      opts.maxGlobalInFlightRpcs > 0
        ? Math.trunc(opts.maxGlobalInFlightRpcs)
        : DEFAULT_MAX_GLOBAL_IN_FLIGHT_RPCS;
    this.droppedFrameLogWindowMs =
      opts.droppedFrameLogWindowMs !== undefined &&
      Number.isFinite(opts.droppedFrameLogWindowMs) &&
      opts.droppedFrameLogWindowMs > 0
        ? Math.trunc(opts.droppedFrameLogWindowMs)
        : DEFAULT_DROPPED_FRAME_LOG_WINDOW_MS;
    this.now = opts.now ?? (() => Date.now());
    this.onStaleDisconnected = opts.onStaleDisconnected;
  }

  private getPendingRpc(deviceId: string, rpcId: string): PendingRpc | undefined {
    return this.pendingRpcsByDevice.get(deviceId)?.get(rpcId);
  }

  private addPendingRpc(deviceId: string, rpcId: string, entry: PendingRpc): void {
    let deviceMap = this.pendingRpcsByDevice.get(deviceId);
    if (!deviceMap) {
      deviceMap = new Map<string, PendingRpc>();
      this.pendingRpcsByDevice.set(deviceId, deviceMap);
    }
    if (!deviceMap.has(rpcId)) {
      this.totalPendingRpcs += 1;
    }
    deviceMap.set(rpcId, entry);
  }

  private deletePendingRpc(deviceId: string, rpcId: string): PendingRpc | undefined {
    const deviceMap = this.pendingRpcsByDevice.get(deviceId);
    if (!deviceMap) return undefined;
    const entry = deviceMap.get(rpcId);
    if (!entry) return undefined;
    deviceMap.delete(rpcId);
    if (deviceMap.size === 0) {
      this.pendingRpcsByDevice.delete(deviceId);
    }
    this.totalPendingRpcs = Math.max(0, this.totalPendingRpcs - 1);
    return entry;
  }

  getTotalPendingRpcCount(): number {
    return this.totalPendingRpcs;
  }

  getHeartbeatIntervalMs(): number {
    return this.heartbeatIntervalMs;
  }

  getHeartbeatTimeoutMs(): number {
    return this.heartbeatTimeoutMs;
  }

  startHeartbeatSweep(): void {
    const canSweep = Number.isFinite(this.sweepIntervalMs) && this.sweepIntervalMs > 0;
    const canPing = Number.isFinite(this.heartbeatIntervalMs) && this.heartbeatIntervalMs > 0;

    if (canSweep && canPing && this.sweepIntervalMs === this.heartbeatIntervalMs) {
      if (this.sweepTimer) return;
      this.sweepTimer = setInterval(() => {
        const now = this.now();
        this.sweepStaleConnections(now);
        this.pingActiveConnections(now);
      }, this.sweepIntervalMs);
      this.sweepTimer.unref?.();
      return;
    }

    if (!this.sweepTimer && canSweep) {
      this.sweepTimer = setInterval(() => {
        this.sweepStaleConnections(this.now());
      }, this.sweepIntervalMs);
      this.sweepTimer.unref?.();
    }
    if (!this.pingTimer && canPing) {
      this.pingTimer = setInterval(() => {
        this.pingActiveConnections(this.now());
      }, this.heartbeatIntervalMs);
      this.pingTimer.unref?.();
    }
  }

  stopHeartbeatSweep(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  pingActiveConnections(now = this.now()): number {
    if (this.connections.size === 0) {
      return 0;
    }
    this.pingSeq = this.pingSeq >= Number.MAX_SAFE_INTEGER ? 1 : this.pingSeq + 1;
    const payload = JSON.stringify({
      type: 'device.ping',
      seq: this.pingSeq,
      tsMs: now,
    });
    let sent = 0;
    for (const conn of Array.from(this.connections.values())) {
      if (conn.socket.readyState !== 1) continue;
      try {
        conn.socket.send(payload);
        sent += 1;
      } catch {
        // Isolate per-socket send failure; stale sockets are reaped by sweepStaleConnections
      }
    }
    return sent;
  }

  sweepStaleConnections(now = this.now()): string[] {
    const expired: string[] = [];
    for (const [deviceId, conn] of Array.from(this.connections.entries())) {
      if (now - conn.lastHeartbeatMs > this.heartbeatTimeoutMs) {
        this.connections.delete(deviceId);
        this.flushAndClearDroppedFrameLog(conn.socket);
        expired.push(deviceId);
        try {
          conn.socket.close(4000, 'HEARTBEAT_TIMEOUT');
        } catch {
          // Ignore close error on broken socket
        }
        this.rejectPendingForDevice(
          deviceId,
          new AppError({
            code: 'DEVICE_OFFLINE',
            status: 503,
            message: `Device ${deviceId} heartbeat timed out`,
            retryable: true,
          }),
        );
        try {
          this.onStaleDisconnected?.(conn);
        } catch {
          // Isolate callback errors during heartbeat sweep
        }
      }
    }
    if (this.connections.size === 0) {
      this.stopHeartbeatSweep();
    }
    return expired;
  }

  registerConnection(conn: ActiveDeviceConnection): void {
    const existing = this.connections.get(conn.deviceId);
    if (existing && existing.socket !== conn.socket) {
      this.flushAndClearDroppedFrameLog(existing.socket);
      try {
        existing.socket.close(4008, 'SESSION_REPLACED');
      } catch {
        // Ignore already-closed stale socket
      }
      this.rejectPendingForDevice(
        conn.deviceId,
        new AppError({
          code: 'DEVICE_OFFLINE',
          status: 503,
          message: 'Device tunnel replaced by a newer connection',
          retryable: true,
        }),
      );
    }
    this.connections.set(conn.deviceId, conn);
    this.startHeartbeatSweep();
  }

  unregisterConnection(deviceId: string, socket: WebSocket): void {
    this.flushAndClearDroppedFrameLog(socket);
    const existing = this.connections.get(deviceId);
    if (existing && existing.socket === socket) {
      this.connections.delete(deviceId);
      if (this.connections.size === 0) {
        this.stopHeartbeatSweep();
      }
      this.rejectPendingForDevice(
        deviceId,
        new AppError({
          code: 'DEVICE_OFFLINE',
          status: 503,
          message: `Device ${deviceId} disconnected`,
          retryable: true,
        }),
      );
    }
  }

  getConnection(deviceId: string): ActiveDeviceConnection | undefined {
    return this.connections.get(deviceId);
  }

  getConnectionByMachineId(
    ownerUserId: string,
    machineId: string,
    spaceId?: string,
  ): ActiveDeviceConnection | undefined {
    for (const conn of this.connections.values()) {
      if (conn.socket.readyState !== 1) continue;
      if (conn.ownerUserId !== ownerUserId) continue;
      if (conn.machineId !== machineId) continue;
      if (spaceId && conn.spaceId !== spaceId) continue;
      return conn;
    }
    return undefined;
  }

  listConnectionsForOwner(ownerUserId: string, spaceId?: string): ActiveDeviceConnection[] {
    const out: ActiveDeviceConnection[] = [];
    for (const conn of this.connections.values()) {
      if (conn.socket.readyState !== 1) continue;
      if (conn.ownerUserId !== ownerUserId) continue;
      if (spaceId && conn.spaceId !== spaceId) continue;
      out.push(conn);
    }
    return out;
  }

  getSocketBufferedAmount(deviceId: string): number {
    const conn = this.connections.get(deviceId);
    if (!conn) return 0;
    return typeof conn.socket.bufferedAmount === 'number' && Number.isFinite(conn.socket.bufferedAmount)
      ? conn.socket.bufferedAmount
      : 0;
  }

  updateCloudShareState(
    deviceId: string,
    update: {
      enabled: boolean;
      machineId?: string | null;
      shareCapabilities?: string[];
    },
    expectedSocket?: WebSocket,
  ): boolean {
    const conn = this.connections.get(deviceId);
    if (!conn || conn.socket.readyState !== 1) return false;
    if (expectedSocket && conn.socket !== expectedSocket) return false;
    conn.cloudShareEnabled = Boolean(update.enabled);
    if (update.machineId !== undefined) {
      conn.machineId = update.machineId;
    }
    if (update.shareCapabilities !== undefined) {
      conn.shareCapabilities = [...update.shareCapabilities];
    }
    return true;
  }

  broadcastCredentialRevoked(
    ownerUserId: string,
    payload: CredentialRevokedEventPayload,
  ): number {
    const frame: Record<string, unknown> = {
      type: 'credential.revoked',
      ...(payload.credentialId ? { credentialId: payload.credentialId } : {}),
      ...(payload.id ? { id: payload.id } : {}),
      ...(payload.spaceId ? { spaceId: payload.spaceId } : {}),
    };
    return this.broadcastToUser(ownerUserId, frame);
  }

  broadcastStandingGrantRevoked(event: {
    spaceId: string;
    grantId: string;
    deviceId: string | null;
    revokedAtMs: number;
  }): number {
    const frame: Record<string, unknown> = {
      type: 'standing_grant.revoked',
      spaceId: event.spaceId,
      grantId: event.grantId,
      deviceId: event.deviceId,
      revokedAtMs: event.revokedAtMs,
    };
    if (event.deviceId) {
      const conn = this.connections.get(event.deviceId);
      if (!conn || conn.spaceId !== event.spaceId) {
        return 0;
      }
      return this.sendFrameToDevice(event.deviceId, frame) ? 1 : 0;
    }
    let sent = 0;
    for (const conn of this.connections.values()) {
      if (conn.spaceId !== event.spaceId) continue;
      if (this.sendFrameToDevice(conn.deviceId, frame)) {
        sent += 1;
      }
    }
    return sent;
  }

  getOnlineState(deviceId: string): DeviceOnlineState | null {
    const conn = this.connections.get(deviceId);
    if (!conn || conn.socket.readyState !== 1) return null;
    return conn.activeJobs > 0 ? 'busy' : 'online_idle';
  }

  getActiveDeviceCount(): number {
    let count = 0;
    for (const conn of this.connections.values()) {
      if (conn.socket.readyState === 1) {
        count += 1;
      }
    }
    return count;
  }

  updateHeartbeat(deviceId: string, activeJobs = 0, now = this.now()): void {
    const conn = this.connections.get(deviceId);
    if (!conn) return;
    conn.lastHeartbeatMs = now;
    conn.activeJobs = activeJobs;
  }

  updateTrustState(deviceId: string, trustMode: DeviceTrustMode, sealIntact: boolean): void {
    const conn = this.connections.get(deviceId);
    if (!conn) return;
    conn.trustMode = sealIntact ? trustMode : 'enforce';
    conn.sealIntact = sealIntact;
  }

  setAccountRemoteEnabled(deviceId: string, socket: WebSocket, enabled: boolean): boolean {
    const conn = this.connections.get(deviceId);
    if (!conn || conn.socket !== socket || conn.socket.readyState !== 1) return false;
    conn.accountRemoteEnabled = Boolean(enabled);
    return true;
  }

  isAccountRemoteEnabled(deviceId: string): boolean {
    const conn = this.connections.get(deviceId);
    return Boolean(conn && conn.socket.readyState === 1 && conn.accountRemoteEnabled === true);
  }

  sendFrameToDevice(deviceId: string, frame: Record<string, unknown>): boolean {
    const conn = this.connections.get(deviceId);
    if (!conn || conn.socket.readyState !== 1) return false;
    try {
      conn.socket.send(JSON.stringify(frame));
      return true;
    } catch {
      return false;
    }
  }

  cancelRpcsForActor(
    deviceId: string,
    actorUserId: string,
    reason = 'REMOTE_GRANT_REVOKED',
  ): number {
    const deviceMap = this.pendingRpcsByDevice.get(deviceId);
    if (!deviceMap) return 0;
    let cancelled = 0;
    for (const [rpcId, entry] of Array.from(deviceMap.entries())) {
      if (entry.actorUserId === actorUserId) {
        if (this.cancelRpc(deviceId, rpcId, reason)) {
          cancelled += 1;
        }
      }
    }
    return cancelled;
  }

  closeForReregister(deviceId: string, reason = 'DEVICE_REREGISTERED'): void {
    const conn = this.connections.get(deviceId);
    if (conn) {
      this.connections.delete(deviceId);
      this.flushAndClearDroppedFrameLog(conn.socket);
      if (this.connections.size === 0) {
        this.stopHeartbeatSweep();
      }
      try {
        conn.socket.close(4008, reason);
      } catch {
        // Ignore close error on broken socket
      }
    }
    this.rejectPendingForDevice(
      deviceId,
      new AppError({
        code: 'DEVICE_OFFLINE',
        status: 503,
        message: 'Device was re-registered; previous tunnel closed',
        retryable: true,
      }),
    );
  }

  broadcastToUser(ownerUserId: string, frame: Record<string, unknown>): number {
    const payload = JSON.stringify(frame);
    let sent = 0;
    for (const conn of this.connections.values()) {
      if (conn.ownerUserId !== ownerUserId || conn.socket.readyState !== 1) continue;
      try {
        conn.socket.send(payload);
        sent += 1;
      } catch {
        // Isolate per-socket send failure so other devices still receive updates
      }
    }
    return sent;
  }

  closeForRevoke(deviceId: string, reason = 'DEVICE_REVOKED'): void {
    const conn = this.connections.get(deviceId);
    if (conn) {
      this.connections.delete(deviceId);
      this.flushAndClearDroppedFrameLog(conn.socket);
      if (this.connections.size === 0) {
        this.stopHeartbeatSweep();
      }
      try {
        conn.socket.close(4003, reason);
      } catch {
        // Ignore close error on broken socket
      }
    }
    this.rejectPendingForDevice(
      deviceId,
      new AppError({
        code: 'DEVICE_REVOKED',
        status: 403,
        message: 'Device was revoked during active request',
      }),
    );
  }

  private rejectPendingForDevice(deviceId: string, err: Error): void {
    const deviceMap = this.pendingRpcsByDevice.get(deviceId);
    if (!deviceMap) return;
    for (const [rpcId, entry] of Array.from(deviceMap.entries())) {
      clearTimeout(entry.timer);
      entry.cleanupAbort?.();
      this.deletePendingRpc(deviceId, rpcId);
      entry.reject(err);
    }
  }

  listActiveRpcs(deviceId?: string): ActiveRpcInfo[] {
    const items: ActiveRpcInfo[] = [];
    if (deviceId) {
      const deviceMap = this.pendingRpcsByDevice.get(deviceId);
      if (!deviceMap) return items;
      for (const entry of deviceMap.values()) {
        items.push({
          rpcId: entry.rpcId,
          deviceId: entry.deviceId,
          spaceId: entry.spaceId,
          actorUserId: entry.actorUserId,
          method: entry.method,
          startedAtMs: entry.startedAtMs,
        });
      }
      return items;
    }
    for (const deviceMap of this.pendingRpcsByDevice.values()) {
      for (const entry of deviceMap.values()) {
        items.push({
          rpcId: entry.rpcId,
          deviceId: entry.deviceId,
          spaceId: entry.spaceId,
          actorUserId: entry.actorUserId,
          method: entry.method,
          startedAtMs: entry.startedAtMs,
        });
      }
    }
    return items;
  }

  cancelRpc(deviceId: string, rpcId: string, reason = 'CANCELLED_BY_CALLER'): boolean {
    const entry = this.deletePendingRpc(deviceId, rpcId);
    if (!entry) return false;

    clearTimeout(entry.timer);
    entry.cleanupAbort?.();

    const conn = this.connections.get(entry.deviceId);
    if (conn) {
      conn.activeJobs = Math.max(0, conn.activeJobs - 1);
      if (conn.socket.readyState === 1) {
        try {
          conn.socket.send(
            JSON.stringify({
              type: 'rpc.cancel',
              rpcId,
              reason,
            }),
          );
        } catch {
          // Ignore send failure on closing tunnel
        }
      }
    }

    entry.reject(
      new AppError({
        code: 'DEVICE_RPC_CANCELLED',
        status: 409,
        message: `Device RPC ${entry.method} cancelled: ${reason}`,
      }),
    );
    return true;
  }

  dispatchRpc(input: {
    rpcId?: string;
    deviceId: string;
    spaceId: string;
    sessionId?: string;
    actorUserId: string;
    executionOwnerId: string;
    permissionTier: PermissionTier;
    method: string;
    params: unknown;
    timeoutMs?: number;
    standingGrantId?: string | null;
    signal?: AbortSignal;
    onStream?: (frame: RpcStreamFrame) => void;
  }): Promise<unknown> {
    if (input.signal?.aborted) {
      return Promise.reject(
        new AppError({
          code: 'DEVICE_RPC_CANCELLED',
          status: 409,
          message: `Device RPC ${input.method} cancelled before dispatch`,
        }),
      );
    }

    const conn = this.connections.get(input.deviceId);
    if (!conn || conn.socket.readyState !== 1) {
      return Promise.reject(
        new AppError({
          code: 'DEVICE_OFFLINE',
          status: 503,
          message: `Device ${input.deviceId} is offline`,
          retryable: true,
        }),
      );
    }

    const rpcId = input.rpcId?.trim() || `rpc_${randomUUID().replace(/-/g, '')}`;
    const deviceMap = this.pendingRpcsByDevice.get(input.deviceId);
    if (deviceMap?.has(rpcId)) {
      return Promise.reject(
        new AppError({
          code: 'VALIDATION_ERROR',
          status: 409,
          message: `Duplicate active rpcId: ${rpcId}`,
        }),
      );
    }

    if ((deviceMap?.size ?? 0) >= this.maxInFlightRpcsPerDevice) {
      return Promise.reject(
        new AppError({
          code: 'RATE_LIMITED',
          status: 429,
          message: `Device ${input.deviceId} reached max in-flight RPC limit (${this.maxInFlightRpcsPerDevice})`,
          retryable: true,
        }),
      );
    }

    if (this.totalPendingRpcs >= this.maxGlobalInFlightRpcs) {
      return Promise.reject(
        new AppError({
          code: 'RATE_LIMITED',
          status: 429,
          message: `Global max in-flight RPC limit (${this.maxGlobalInFlightRpcs}) reached`,
          retryable: true,
        }),
      );
    }

    const timeoutMs = input.timeoutMs ?? 15_000;
    const startedAtMs = Date.now();
    const boundSocket = conn.socket;

    return new Promise((resolve, reject) => {
      let cleanupAbort: (() => void) | undefined;

      const timer = setTimeout(() => {
        const entry = this.deletePendingRpc(input.deviceId, rpcId);
        if (!entry) return;
        entry.cleanupAbort?.();
        conn.activeJobs = Math.max(0, conn.activeJobs - 1);
        if (boundSocket.readyState === 1) {
          try {
            boundSocket.send(
              JSON.stringify({
                type: 'rpc.cancel',
                rpcId,
                reason: 'TIMEOUT',
              }),
            );
          } catch {
            // Ignore send error
          }
        }
        reject(
          new AppError({
            code: 'DEVICE_OFFLINE',
            status: 504,
            message: `Device RPC ${input.method} timed out after ${timeoutMs}ms`,
            retryable: true,
          }),
        );
      }, timeoutMs);

      if (input.signal) {
        const onAbort = () => {
          const reason =
            typeof input.signal?.reason === 'string'
              ? input.signal.reason
              : input.signal?.reason instanceof Error
                ? input.signal.reason.message
                : 'ABORTED';
          this.cancelRpc(input.deviceId, rpcId, reason);
        };
        input.signal.addEventListener('abort', onAbort, { once: true });
        cleanupAbort = () => input.signal?.removeEventListener('abort', onAbort);
      }

      this.addPendingRpc(input.deviceId, rpcId, {
        rpcId,
        deviceId: input.deviceId,
        socket: boundSocket,
        spaceId: input.spaceId,
        actorUserId: input.actorUserId,
        method: input.method,
        startedAtMs,
        onStream: input.onStream,
        cleanupAbort,
        resolve: (value) => {
          conn.activeJobs = Math.max(0, conn.activeJobs - 1);
          resolve(value);
        },
        reject: (err) => {
          conn.activeJobs = Math.max(0, conn.activeJobs - 1);
          reject(err);
        },
        timer,
      });

      conn.activeJobs += 1;
      const frame = {
        type: 'rpc.request',
        rpcId,
        spaceId: input.spaceId,
        deviceId: input.deviceId,
        sessionId: input.sessionId ?? null,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        permissionTier: input.permissionTier,
        method: input.method,
        params: input.params ?? {},
        timeoutMs,
        standingGrantId: input.standingGrantId ?? null,
      };
      try {
        boundSocket.send(JSON.stringify(frame));
      } catch {
        clearTimeout(timer);
        cleanupAbort?.();
        this.deletePendingRpc(input.deviceId, rpcId);
        conn.activeJobs = Math.max(0, conn.activeJobs - 1);
        reject(
          new AppError({
            code: 'DEVICE_OFFLINE',
            status: 503,
            message: `Failed to send RPC ${input.method} over device ${input.deviceId} tunnel`,
            retryable: true,
          }),
        );
      }
    });
  }

  private flushAndClearDroppedFrameLog(socket: WebSocket): void {
    const state = this.droppedFrameLogBySocket.get(socket);
    if (!state) return;
    this.droppedFrameLogBySocket.delete(socket);
    if (state.suppressedCount > 0) {
      console.warn(
        JSON.stringify({
          level: 'warn',
          event: 'device_rpc_frame_dropped',
          frameType: state.lastFrameType,
          senderDeviceId: state.lastSenderDeviceId,
          rpcId: truncateRpcIdForLog(state.lastRpcId),
          reason: state.lastReason,
          droppedCount: state.suppressedCount,
        }),
      );
    }
  }

  private logDroppedRpcFrame(
    frameType: 'rpc.stream' | 'rpc.response',
    senderDeviceId: string,
    senderSocket: WebSocket,
    rpcId: string,
    reason: string,
  ): void {
    const now = this.now();
    const loggedRpcId = truncateRpcIdForLog(rpcId);
    const state = this.droppedFrameLogBySocket.get(senderSocket);
    if (!state) {
      console.warn(
        JSON.stringify({
          level: 'warn',
          event: 'device_rpc_frame_dropped',
          frameType,
          senderDeviceId,
          rpcId: loggedRpcId,
          reason,
          droppedCount: 1,
        }),
      );
      this.droppedFrameLogBySocket.set(senderSocket, {
        windowStartMs: now,
        suppressedCount: 0,
        lastFrameType: frameType,
        lastSenderDeviceId: senderDeviceId,
        lastRpcId: loggedRpcId,
        lastReason: reason,
      });
      return;
    }

    if (now - state.windowStartMs < this.droppedFrameLogWindowMs) {
      state.suppressedCount += 1;
      state.lastFrameType = frameType;
      state.lastSenderDeviceId = senderDeviceId;
      state.lastRpcId = loggedRpcId;
      state.lastReason = reason;
      return;
    }

    const droppedCount = state.suppressedCount + 1;
    console.warn(
      JSON.stringify({
        level: 'warn',
        event: 'device_rpc_frame_dropped',
        frameType,
        senderDeviceId,
        rpcId: loggedRpcId,
        reason,
        droppedCount,
      }),
    );
    state.windowStartMs = now;
    state.suppressedCount = 0;
    state.lastFrameType = frameType;
    state.lastSenderDeviceId = senderDeviceId;
    state.lastRpcId = loggedRpcId;
    state.lastReason = reason;
  }

  private resolveOwnedPendingRpc(
    frameType: 'rpc.stream' | 'rpc.response',
    senderDeviceId: string,
    senderSocket: WebSocket,
    rpcId: string,
  ): PendingRpc | undefined {
    const activeConn = this.connections.get(senderDeviceId);
    const entry = this.getPendingRpc(senderDeviceId, rpcId);
    if (!activeConn || activeConn.socket !== senderSocket || !entry || entry.socket !== senderSocket) {
      const reason =
        !activeConn || activeConn.socket !== senderSocket
          ? 'stale_or_unregistered_socket'
          : !entry
            ? 'unknown_or_unowned_rpc_id'
            : 'socket_mismatch';
      this.logDroppedRpcFrame(frameType, senderDeviceId, senderSocket, rpcId, reason);
      return undefined;
    }
    return entry;
  }

  handleRpcStream(senderDeviceId: string, senderSocket: WebSocket, frame: RpcStreamFrame): void {
    const entry = this.resolveOwnedPendingRpc('rpc.stream', senderDeviceId, senderSocket, frame.rpcId);
    if (!entry) return;
    entry.onStream?.(frame);
  }

  handleRpcResponse(
    senderDeviceId: string,
    senderSocket: WebSocket,
    frame: {
      rpcId: string;
      ok: boolean;
      result?: unknown;
      error?: {
        code?: string;
        message?: string;
        details?: Record<string, unknown>;
        retryable?: boolean;
      };
    },
  ): void {
    const entry = this.resolveOwnedPendingRpc(
      'rpc.response',
      senderDeviceId,
      senderSocket,
      frame.rpcId,
    );
    if (!entry) return;
    clearTimeout(entry.timer);
    entry.cleanupAbort?.();
    this.deletePendingRpc(senderDeviceId, frame.rpcId);
    if (frame.ok) {
      entry.resolve(frame.result);
      return;
    }
    const mapped = mapDeviceRpcErrorCode(frame.error?.code);
    const details =
      mapped.code === 'INTERNAL_ERROR' && frame.error?.code && frame.error.code !== 'INTERNAL_ERROR'
        ? { ...(frame.error.details ?? {}), rawCode: frame.error.code }
        : frame.error?.details;
    entry.reject(
      new AppError({
        code: mapped.code,
        status: mapped.status,
        message: frame.error?.message || 'Device RPC failed',
        retryable: frame.error?.retryable,
        details,
      }),
    );
  }

  closeAll(): void {
    this.stopHeartbeatSweep();
    const shutdownErr = new AppError({
      code: 'DEVICE_OFFLINE',
      status: 503,
      message: 'Server shutting down',
      retryable: true,
    });
    for (const [deviceId, conn] of this.connections.entries()) {
      this.flushAndClearDroppedFrameLog(conn.socket);
      try {
        conn.socket.close(1001, 'SERVER_SHUTDOWN');
      } catch {
        // Ignore shutdown errors
      }
      this.rejectPendingForDevice(deviceId, shutdownErr);
    }
    for (const deviceId of Array.from(this.pendingRpcsByDevice.keys())) {
      this.rejectPendingForDevice(deviceId, shutdownErr);
    }
    this.connections.clear();
    this.pendingRpcsByDevice.clear();
    this.totalPendingRpcs = 0;
  }
}
