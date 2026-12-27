/**
 * Plane A Multiplexed Stream Router (`stream.open`, `stream.item`, `stream.end`,
 * `stream.error`, `stream.cancel`).
 *
 * Strictly ephemeral in-RAM tracking with `downstreamSocket -> Set<streamId>`
 * leak prevention, orphan sweeper, endpoint allowlist (`ALLOWED_STREAM_ENDPOINTS`),
 * per-tunnel/per-downstream concurrency caps (`STREAM_LIMIT_EXCEEDED`), and
 * outbox backpressure protection (`BACKPRESSURE_OVERFLOW`).
 */

import { randomUUID } from 'node:crypto';
import { AppError } from '../../shared/errors.js';
import {
  formatPeerId,
  makePeerOfflineErrorPayload,
  parsePeerId,
  prefixPeerEntityIds,
  stripPeerEntityIds,
} from '../../shared/peer-id.js';
import {
  ALLOWED_STREAM_ENDPOINTS,
  LIVE_SHARE_QUOTAS,
  type AllowedStreamEndpoint,
  type PeerStreamCallbacks,
  type PeerStreamHandle,
  type TunnelStreamInboundFrame,
  type TunnelStreamOutboundFrame,
} from './types.js';

const ALLOWED_ENDPOINT_SET: ReadonlySet<string> = new Set(ALLOWED_STREAM_ENDPOINTS);

export interface StreamRouterDeps {
  sendTunnelFrame: (deviceId: string, frame: TunnelStreamOutboundFrame) => boolean;
  getTunnelBufferedAmount?: (deviceId: string) => number;
  isDownstreamAlive?: (downstreamId: string) => boolean;
  maxConcurrentStreamsPerTunnel?: number;
  maxConcurrentStreamsPerDownstream?: number;
  maxStreamOutboxBytes?: number;
  orphanSweeperIntervalMs?: number;
  now?: () => number;
}

const SESSION_FOLLOW_OVERFLOW_WINDOWS: ReadonlyArray<{
  maxMessages: number;
  turnWindow?: { minMessages: number; minTurns: number };
}> = [
  { maxMessages: 20, turnWindow: { minMessages: 10, minTurns: 1 } },
  { maxMessages: 8 },
  { maxMessages: 2 },
  { maxMessages: 1 },
];

function rewriteSessionFollowWindow(
  payload: Record<string, unknown>,
  win: { maxMessages: number; turnWindow?: { minMessages: number; minTurns: number } },
): Record<string, unknown> {
  const args = isRecord(payload.args) ? payload.args : null;
  const req = args && isRecord(args.request) ? args.request : null;
  const nextReq: Record<string, unknown> = {
    ...(req ?? args ?? payload),
    maxMessages: win.maxMessages,
  };
  if (win.turnWindow) {
    nextReq.turnWindow = win.turnWindow;
  } else {
    delete nextReq.turnWindow;
  }
  if (args && req) return { ...payload, args: { ...args, request: nextReq } };
  if (args) return { ...payload, args: nextReq };
  return nextReq;
}

interface ActiveStreamEntry {
  streamId: string;
  ownerUserId: string;
  spaceId: string;
  machineId: string;
  deviceId: string;
  hostName: string;
  downstreamId: string;
  endpoint: AllowedStreamEndpoint;
  localSessionId: string | null;
  strippedPayload: Record<string, unknown>;
  hasReceivedItem: boolean;
  overflowRetryIndex: number;
  callbacks: PeerStreamCallbacks;
  openedAtMs: number;
  lastActivityAtMs: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function cleanStr(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function extractLocalSessionIdFromPayload(payload: unknown): string | null {
  if (!isRecord(payload)) return null;
  const args = isRecord(payload.args) ? payload.args : payload;
  const req = isRecord(args.request) ? args.request : args;
  const addr = isRecord(req.address) ? req.address : null;
  const candidate =
    cleanStr(addr?.childSessionId) ||
    cleanStr(addr?.sessionId) ||
    cleanStr(req.sessionId) ||
    cleanStr(args.sessionId) ||
    cleanStr(payload.sessionId);
  return candidate || null;
}

function prefixSinglePeerId(raw: string, machineId: string): string {
  if (!raw || raw.trim().length === 0 || /[\0\r\n]/.test(raw)) return raw;
  const parsed = parsePeerId(raw);
  return parsed && parsed.machineId === machineId ? raw : formatPeerId(machineId, raw);
}

/**
 * Narrowly rewrite only session envelope identifiers on `session/follow` frames so
 * `records[]` and live `event` payloads stay byte-faithful to Harness wire validation.
 */
function prefixSessionFollowFrame(machineId: string, value: unknown): unknown {
  if (!isRecord(value)) return value;
  const out: Record<string, unknown> = { ...value };
  if (typeof out.sessionId === 'string') {
    out.sessionId = prefixSinglePeerId(out.sessionId, machineId);
  }
  if (isRecord(out.header)) {
    const nextHeader: Record<string, unknown> = { ...out.header };
    if (typeof nextHeader.id === 'string') {
      nextHeader.id = prefixSinglePeerId(nextHeader.id, machineId);
    }
    if (typeof nextHeader.parentSession === 'string') {
      nextHeader.parentSession = prefixSinglePeerId(nextHeader.parentSession, machineId);
    }
    out.header = nextHeader;
  }
  if (isRecord(out.trace) && typeof out.trace.sessionId === 'string') {
    out.trace = {
      ...out.trace,
      sessionId: prefixSinglePeerId(out.trace.sessionId, machineId),
    };
  }
  if (isRecord(out.projections) && isRecord(out.projections.values)) {
    const catalog = out.projections.values.subagentCatalog;
    if (Array.isArray(catalog)) {
      out.projections = {
        ...out.projections,
        values: {
          ...out.projections.values,
          subagentCatalog: catalog.map((entry) =>
            isRecord(entry) && typeof entry.id === 'string'
              ? { ...entry, id: prefixSinglePeerId(entry.id, machineId) }
              : entry,
          ),
        },
      };
    }
  }
  return out;
}

function prefixStreamItemValue(
  endpoint: AllowedStreamEndpoint,
  machineId: string,
  value: unknown,
): unknown {
  if (endpoint === '/dsh-bots/events') {
    return prefixPeerEntityIds(value, machineId, { mode: 'bot' });
  }
  if (endpoint === 'session/follow') {
    return prefixSessionFollowFrame(machineId, value);
  }
  const prefixed = prefixPeerEntityIds(value, machineId, { mode: 'session' });
  // `$events` emit frames carry raw sessionId strings inside `args[0]` for `api-session/removed`
  if (
    endpoint === '$events' &&
    isRecord(prefixed) &&
    prefixed.type === 'emit' &&
    prefixed.event === 'api-session/removed' &&
    Array.isArray(prefixed.args) &&
    typeof prefixed.args[0] === 'string' &&
    prefixed.args[0].trim().length > 0
  ) {
    const rawSid = prefixed.args[0];
    const prefixedSid = prefixSinglePeerId(rawSid, machineId);
    return {
      ...prefixed,
      args: [prefixedSid, ...prefixed.args.slice(1)],
    };
  }
  return prefixed;
}

export class LiveShareStreamRouter {
  private readonly streamsById = new Map<string, ActiveStreamEntry>();
  private readonly streamsByDownstream = new Map<string, Set<string>>();
  private readonly streamsByDevice = new Map<string, Set<string>>();
  private readonly maxConcurrentStreamsPerTunnel: number;
  private readonly maxConcurrentStreamsPerDownstream: number;
  private readonly maxStreamOutboxBytes: number;
  private readonly orphanSweeperIntervalMs: number;
  private readonly now: () => number;
  private sweeperTimer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly deps: StreamRouterDeps) {
    this.maxConcurrentStreamsPerTunnel =
      deps.maxConcurrentStreamsPerTunnel ?? LIVE_SHARE_QUOTAS.maxConcurrentStreamsPerTunnel;
    this.maxConcurrentStreamsPerDownstream =
      deps.maxConcurrentStreamsPerDownstream ?? LIVE_SHARE_QUOTAS.maxConcurrentStreamsPerTunnel;
    this.maxStreamOutboxBytes = deps.maxStreamOutboxBytes ?? LIVE_SHARE_QUOTAS.maxStreamOutboxBytes;
    this.orphanSweeperIntervalMs =
      deps.orphanSweeperIntervalMs ?? LIVE_SHARE_QUOTAS.orphanSweeperIntervalMs;
    this.now = deps.now ?? (() => Date.now());
  }

  private ensureSweeperStarted(): void {
    if (this.sweeperTimer !== null) return;
    if (!Number.isFinite(this.orphanSweeperIntervalMs) || this.orphanSweeperIntervalMs <= 0) return;
    this.sweeperTimer = setInterval(() => {
      this.sweepOrphanStreams();
    }, this.orphanSweeperIntervalMs);
    this.sweeperTimer.unref?.();
  }

  private stopSweeperIfIdle(): void {
    if (this.streamsById.size === 0 && this.sweeperTimer !== null) {
      clearInterval(this.sweeperTimer);
      this.sweeperTimer = null;
    }
  }

  private removeEntry(streamId: string): ActiveStreamEntry | undefined {
    const entry = this.streamsById.get(streamId);
    if (!entry) return undefined;
    this.streamsById.delete(streamId);

    const dsSet = this.streamsByDownstream.get(entry.downstreamId);
    if (dsSet) {
      dsSet.delete(streamId);
      if (dsSet.size === 0) {
        this.streamsByDownstream.delete(entry.downstreamId);
      }
    }

    const devSet = this.streamsByDevice.get(entry.deviceId);
    if (devSet) {
      devSet.delete(streamId);
      if (devSet.size === 0) {
        this.streamsByDevice.delete(entry.deviceId);
      }
    }

    this.stopSweeperIfIdle();
    return entry;
  }

  openStream(
    params: {
      ownerUserId: string;
      spaceId: string;
      machineId: string;
      deviceId: string;
      hostName: string;
      downstreamId: string;
      endpoint: AllowedStreamEndpoint | string;
      payload?: Record<string, unknown>;
      streamId?: string;
    },
    callbacks: PeerStreamCallbacks,
  ): PeerStreamHandle {
    const endpoint = cleanStr(params.endpoint);
    if (!ALLOWED_ENDPOINT_SET.has(endpoint)) {
      throw new AppError({
        code: 'STREAM_ENDPOINT_FORBIDDEN',
        status: 403,
        message: `Stream endpoint not permitted: ${endpoint || '(empty)'}`,
      });
    }

    const streamId = cleanStr(params.streamId) || `str_${randomUUID().replace(/-/g, '')}`;
    if (this.streamsById.has(streamId)) {
      this.cancelStream(streamId, 'replaced');
    }

    const deviceStreams = this.streamsByDevice.get(params.deviceId);
    if (deviceStreams && deviceStreams.size >= this.maxConcurrentStreamsPerTunnel) {
      throw new AppError({
        code: 'STREAM_LIMIT_EXCEEDED',
        status: 429,
        message: `Concurrent stream limit (${this.maxConcurrentStreamsPerTunnel}) exceeded for device ${params.deviceId}`,
      });
    }

    const downstreamStreams = this.streamsByDownstream.get(params.downstreamId);
    if (downstreamStreams && downstreamStreams.size >= this.maxConcurrentStreamsPerDownstream) {
      throw new AppError({
        code: 'STREAM_LIMIT_EXCEEDED',
        status: 429,
        message: `Concurrent stream limit (${this.maxConcurrentStreamsPerDownstream}) exceeded for downstream socket`,
      });
    }

    const stripMode = endpoint === '/dsh-bots/events' ? 'bot' : 'session';
    const strippedPayload = params.payload
      ? stripPeerEntityIds(params.payload, params.machineId, { mode: stripMode })
      : { args: {} };

    const openFrame: TunnelStreamOutboundFrame = {
      type: 'stream.open',
      streamId,
      endpoint: endpoint as AllowedStreamEndpoint,
      payload: strippedPayload,
    };

    const sent = this.deps.sendTunnelFrame(params.deviceId, openFrame);
    if (!sent) {
      const offline = makePeerOfflineErrorPayload(params.machineId, params.hostName);
      throw new AppError({
        code: 'peer/offline',
        status: 503,
        message: offline.message,
        details: offline.details,
      });
    }

    const now = this.now();
    const entry: ActiveStreamEntry = {
      streamId,
      ownerUserId: params.ownerUserId,
      spaceId: params.spaceId,
      machineId: params.machineId,
      deviceId: params.deviceId,
      hostName: params.hostName,
      downstreamId: params.downstreamId,
      endpoint: endpoint as AllowedStreamEndpoint,
      localSessionId:
        endpoint === 'session/follow' ? extractLocalSessionIdFromPayload(strippedPayload) : null,
      strippedPayload,
      hasReceivedItem: false,
      overflowRetryIndex: 0,
      callbacks,
      openedAtMs: now,
      lastActivityAtMs: now,
    };

    this.streamsById.set(streamId, entry);

    let dsSet = this.streamsByDownstream.get(params.downstreamId);
    if (!dsSet) {
      dsSet = new Set();
      this.streamsByDownstream.set(params.downstreamId, dsSet);
    }
    dsSet.add(streamId);

    let devSet = this.streamsByDevice.get(params.deviceId);
    if (!devSet) {
      devSet = new Set();
      this.streamsByDevice.set(params.deviceId, devSet);
    }
    devSet.add(streamId);

    this.ensureSweeperStarted();

    return {
      streamId,
      machineId: params.machineId,
      deviceId: params.deviceId,
      endpoint,
      cancel: (reason?: string) => this.cancelStream(streamId, reason),
    };
  }

  handleTunnelStreamFrame(deviceId: string, frame: TunnelStreamInboundFrame): void {
    const entry = this.streamsById.get(frame.streamId);
    if (!entry || entry.deviceId !== deviceId) {
      // Unknown or spoofed streamId: synthesize stream.cancel to stop orphan upstream emission
      if (frame.type === 'stream.item' && !entry) {
        this.deps.sendTunnelFrame(deviceId, {
          type: 'stream.cancel',
          streamId: frame.streamId,
          reason: 'orphan-reaped',
        });
      }
      return;
    }

    entry.lastActivityAtMs = this.now();

    if (frame.type === 'stream.item') {
      const frameBytes = Buffer.byteLength(JSON.stringify(frame), 'utf8');
      const bufferedBytes = this.deps.getTunnelBufferedAmount?.(deviceId) ?? 0;
      const isSnapshot =
        entry.endpoint === 'session/follow' &&
        isRecord(frame.value) &&
        (frame.value.type === 'snapshot' || frame.value.type === 'baseline');
      const effectiveCap =
        isSnapshot && bufferedBytes === 0
          ? Math.max(this.maxStreamOutboxBytes, LIVE_SHARE_QUOTAS.maxSingleSnapshotFrameBytes)
          : this.maxStreamOutboxBytes;
      if (frameBytes + bufferedBytes > effectiveCap) {
        this.removeEntry(frame.streamId);
        this.deps.sendTunnelFrame(deviceId, {
          type: 'stream.cancel',
          streamId: frame.streamId,
          reason: 'backpressure-overflow',
        });
        try {
          entry.callbacks.onError?.({
            type: 'stream.error',
            streamId: frame.streamId,
            error: {
              code: 'BACKPRESSURE_OVERFLOW',
              message: `Stream outbox exceeded ${effectiveCap} bytes`,
            },
          });
        } catch {
          // Isolate downstream callback failure
        }
        return;
      }

      entry.hasReceivedItem = true;
      const prefixedValue = prefixStreamItemValue(entry.endpoint, entry.machineId, frame.value);
      try {
        entry.callbacks.onItem({
          type: 'stream.item',
          streamId: frame.streamId,
          seq: frame.seq,
          value: prefixedValue,
        });
      } catch {
        // Downstream consumer threw; cancel upstream to avoid leaking stream
        this.cancelStream(frame.streamId, 'downstream-error');
      }
      return;
    }

    if (frame.type === 'stream.end') {
      this.removeEntry(frame.streamId);
      try {
        entry.callbacks.onEnd?.(frame);
      } catch {
        // Isolate callback failure
      }
      return;
    }

    if (frame.type === 'stream.error') {
      if (
        entry.endpoint === 'session/follow' &&
        frame.error.code === 'BACKPRESSURE_OVERFLOW' &&
        !entry.hasReceivedItem &&
        entry.overflowRetryIndex < SESSION_FOLLOW_OVERFLOW_WINDOWS.length
      ) {
        const nextWin = SESSION_FOLLOW_OVERFLOW_WINDOWS[entry.overflowRetryIndex]!;
        const nextPayload = rewriteSessionFollowWindow(entry.strippedPayload, nextWin);
        entry.overflowRetryIndex += 1;
        entry.strippedPayload = nextPayload;
        const resent = this.deps.sendTunnelFrame(entry.deviceId, {
          type: 'stream.open',
          streamId: entry.streamId,
          endpoint: entry.endpoint,
          payload: nextPayload,
        });
        if (resent) return;
      }
      this.removeEntry(frame.streamId);
      try {
        entry.callbacks.onError?.(frame);
      } catch {
        // Isolate callback failure
      }
    }
  }

  cancelStream(streamId: string, reason = 'cancelled'): boolean {
    const entry = this.removeEntry(streamId);
    if (!entry) return false;
    this.deps.sendTunnelFrame(entry.deviceId, {
      type: 'stream.cancel',
      streamId,
      reason,
    });
    return true;
  }

  closeDownstreamSocket(downstreamId: string, reason = 'downstream-closed'): number {
    const dsSet = this.streamsByDownstream.get(downstreamId);
    if (!dsSet || dsSet.size === 0) return 0;
    const streamIds = Array.from(dsSet);
    let cancelled = 0;
    for (const streamId of streamIds) {
      if (this.cancelStream(streamId, reason)) {
        cancelled += 1;
      }
    }
    return cancelled;
  }

  terminateDeviceStreams(
    deviceId: string,
    options: {
      sendCancelUpstream?: boolean;
      reason?: string;
      errorCode?: string;
      errorMessage?: string;
    } = {},
  ): number {
    const devSet = this.streamsByDevice.get(deviceId);
    if (!devSet || devSet.size === 0) return 0;
    const streamIds = Array.from(devSet);
    const reason = options.reason ?? 'peer-offline';
    const sendCancelUpstream = options.sendCancelUpstream ?? true;
    let terminated = 0;

    for (const streamId of streamIds) {
      const entry = this.removeEntry(streamId);
      if (!entry) continue;
      terminated += 1;

      if (sendCancelUpstream) {
        this.deps.sendTunnelFrame(entry.deviceId, {
          type: 'stream.cancel',
          streamId,
          reason,
        });
      }

      const errorPayload = options.errorCode
        ? {
            code: options.errorCode,
            message: options.errorMessage ?? 'Stream terminated',
            details: {
              originMachineId: entry.machineId,
              originHostName: entry.hostName,
            },
          }
        : makePeerOfflineErrorPayload(entry.machineId, entry.hostName);

      try {
        entry.callbacks.onError?.({
          type: 'stream.error',
          streamId,
          error: errorPayload,
        });
      } catch {
        // Isolate callback errors during mass teardown
      }
    }
    return terminated;
  }

  evictSessionStreams(deviceId: string, localSessionIds: ReadonlySet<string>): number {
    if (localSessionIds.size === 0) return 0;
    const devSet = this.streamsByDevice.get(deviceId);
    if (!devSet || devSet.size === 0) return 0;
    let evicted = 0;

    for (const streamId of Array.from(devSet)) {
      const entry = this.streamsById.get(streamId);
      if (!entry || !entry.localSessionId || !localSessionIds.has(entry.localSessionId)) {
        continue;
      }
      this.removeEntry(streamId);
      evicted += 1;
      this.deps.sendTunnelFrame(entry.deviceId, {
        type: 'stream.cancel',
        streamId,
        reason: 'excluded-local-only',
      });
      try {
        entry.callbacks.onError?.({
          type: 'stream.error',
          streamId,
          error: {
            code: 'EXCLUDED_LOCAL_ONLY',
            message: 'Session is excluded (local-only)',
            details: {
              originMachineId: entry.machineId,
              originHostName: entry.hostName,
            },
          },
        });
      } catch {
        // Isolate callback error
      }
    }
    return evicted;
  }

  sweepOrphanStreams(): number {
    if (!this.deps.isDownstreamAlive) return 0;
    let reaped = 0;
    for (const [downstreamId, streamIds] of Array.from(this.streamsByDownstream.entries())) {
      if (this.deps.isDownstreamAlive(downstreamId)) continue;
      for (const streamId of Array.from(streamIds)) {
        if (this.cancelStream(streamId, 'orphan-reaped')) {
          reaped += 1;
        }
      }
    }
    return reaped;
  }

  getActiveCount(): number {
    return this.streamsById.size;
  }

  getDownstreamStreamIds(downstreamId: string): string[] {
    const set = this.streamsByDownstream.get(downstreamId);
    return set ? Array.from(set) : [];
  }

  close(): void {
    if (this.sweeperTimer !== null) {
      clearInterval(this.sweeperTimer);
      this.sweeperTimer = null;
    }
    for (const [streamId, entry] of Array.from(this.streamsById.entries())) {
      this.deps.sendTunnelFrame(entry.deviceId, {
        type: 'stream.cancel',
        streamId,
        reason: 'server-shutdown',
      });
    }
    this.streamsById.clear();
    this.streamsByDownstream.clear();
    this.streamsByDevice.clear();
  }
}
