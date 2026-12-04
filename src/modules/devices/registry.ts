import { randomUUID } from 'node:crypto';
import type { WebSocket } from 'ws';
import { AppError, type ErrorCode } from '../../shared/errors.js';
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
    case 'RUNTIME_UNAVAILABLE':
      return { code: 'RUNTIME_UNAVAILABLE', status: 503 };
    case 'DEVICE_OFFLINE':
      return { code: 'DEVICE_OFFLINE', status: 503 };
    case 'DEVICE_REVOKED':
      return { code: 'DEVICE_REVOKED', status: 403 };
    case 'DEVICE_RPC_CANCELLED':
      return { code: 'DEVICE_RPC_CANCELLED', status: 409 };
    default:
      return { code: 'INTERNAL_ERROR', status: 502 };
  }
}

export class DeviceTunnelRegistry {
  private readonly connections = new Map<string, ActiveDeviceConnection>();
  private readonly pendingRpcs = new Map<string, PendingRpc>();

  registerConnection(conn: ActiveDeviceConnection): void {
    const existing = this.connections.get(conn.deviceId);
    if (existing && existing.socket !== conn.socket) {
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
  }

  unregisterConnection(deviceId: string, socket: WebSocket): void {
    const existing = this.connections.get(deviceId);
    if (existing && existing.socket === socket) {
      this.connections.delete(deviceId);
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

  updateHeartbeat(deviceId: string, activeJobs = 0): void {
    const conn = this.connections.get(deviceId);
    if (!conn) return;
    conn.lastHeartbeatMs = Date.now();
    conn.activeJobs = activeJobs;
  }

  updateTrustState(deviceId: string, trustMode: DeviceTrustMode, sealIntact: boolean): void {
    const conn = this.connections.get(deviceId);
    if (!conn) return;
    conn.trustMode = sealIntact ? trustMode : 'enforce';
    conn.sealIntact = sealIntact;
  }

  closeForRevoke(deviceId: string, reason = 'DEVICE_REVOKED'): void {
    const conn = this.connections.get(deviceId);
    if (conn) {
      this.connections.delete(deviceId);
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
    for (const [rpcId, entry] of this.pendingRpcs.entries()) {
      if (entry.deviceId === deviceId) {
        clearTimeout(entry.timer);
        entry.cleanupAbort?.();
        this.pendingRpcs.delete(rpcId);
        entry.reject(err);
      }
    }
  }

  listActiveRpcs(deviceId?: string): ActiveRpcInfo[] {
    const items: ActiveRpcInfo[] = [];
    for (const entry of this.pendingRpcs.values()) {
      if (!deviceId || entry.deviceId === deviceId) {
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

  cancelRpc(rpcId: string, reason = 'CANCELLED_BY_CALLER'): boolean {
    const entry = this.pendingRpcs.get(rpcId);
    if (!entry) return false;

    clearTimeout(entry.timer);
    entry.cleanupAbort?.();
    this.pendingRpcs.delete(rpcId);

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
    if (this.pendingRpcs.has(rpcId)) {
      return Promise.reject(
        new AppError({
          code: 'VALIDATION_ERROR',
          status: 409,
          message: `Duplicate active rpcId: ${rpcId}`,
        }),
      );
    }

    const timeoutMs = input.timeoutMs ?? 15_000;
    const startedAtMs = Date.now();

    return new Promise((resolve, reject) => {
      let cleanupAbort: (() => void) | undefined;

      const timer = setTimeout(() => {
        const entry = this.pendingRpcs.get(rpcId);
        if (!entry) return;
        this.pendingRpcs.delete(rpcId);
        entry.cleanupAbort?.();
        conn.activeJobs = Math.max(0, conn.activeJobs - 1);
        if (conn.socket.readyState === 1) {
          try {
            conn.socket.send(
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
          this.cancelRpc(rpcId, reason);
        };
        input.signal.addEventListener('abort', onAbort, { once: true });
        cleanupAbort = () => input.signal?.removeEventListener('abort', onAbort);
      }

      this.pendingRpcs.set(rpcId, {
        rpcId,
        deviceId: input.deviceId,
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
        conn.socket.send(JSON.stringify(frame));
      } catch {
        clearTimeout(timer);
        cleanupAbort?.();
        this.pendingRpcs.delete(rpcId);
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

  handleRpcStream(frame: RpcStreamFrame): void {
    const entry = this.pendingRpcs.get(frame.rpcId);
    if (!entry) return;
    entry.onStream?.(frame);
  }

  handleRpcResponse(frame: {
    rpcId: string;
    ok: boolean;
    result?: unknown;
    error?: { code?: string; message?: string };
  }): void {
    const entry = this.pendingRpcs.get(frame.rpcId);
    if (!entry) return;
    clearTimeout(entry.timer);
    entry.cleanupAbort?.();
    this.pendingRpcs.delete(frame.rpcId);
    if (frame.ok) {
      entry.resolve(frame.result);
      return;
    }
    const mapped = mapDeviceRpcErrorCode(frame.error?.code);
    entry.reject(
      new AppError({
        code: mapped.code,
        status: mapped.status,
        message: frame.error?.message || 'Device RPC failed',
      }),
    );
  }

  closeAll(): void {
    for (const [deviceId, conn] of this.connections.entries()) {
      try {
        conn.socket.close(1001, 'SERVER_SHUTDOWN');
      } catch {
        // Ignore shutdown errors
      }
      this.rejectPendingForDevice(
        deviceId,
        new AppError({
          code: 'DEVICE_OFFLINE',
          status: 503,
          message: 'Server shutting down',
          retryable: true,
        }),
      );
    }
    this.connections.clear();
  }
}
