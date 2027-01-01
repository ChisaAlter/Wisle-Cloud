/**
 * Plane A Online-Only Live Federation Service (`LiveShareGateway`).
 *
 * Combines ephemeral RAM `LiveShareCatalogStore`, multiplexed `LiveShareStreamRouter`,
 * stateless `peer~<machineId>~` RPC routing with server-side `actorUserId` injection,
 * Bot RPC method classification (`DSH_BOTS_METHOD_FORBIDDEN`), parallel `session/search`
 * fan-out, and real-time bot/catalog event subscriptions.
 *
 * ZERO-PERSISTENCE INVARIANT: ZERO DB writes, ZERO disk writes for Plane A state.
 */

import { AppError } from '../../shared/errors.js';
import {
  classifyPeerBotMethod,
  isValidMachineId,
  LIVE_PEER_DELETE_SOURCE_ONLY_CODE,
  makePeerOfflineErrorPayload,
  prefixPeerEntityIds,
  stripPeerEntityIds,
} from '../../shared/peer-id.js';
import type { DevicesService } from '../devices/service.js';
import { isLiveShareRpcMethod, resolveDeviceMethodTier } from '../devices/version-gate.js';
import { LiveShareCatalogStore } from './catalog-store.js';
import { LiveShareStreamRouter } from './stream-router.js';
import {
  LIVE_SHARE_QUOTAS,
  type AllowedStreamEndpoint,
  type BotEventsChangedPayload,
  type CatalogChangeEvent,
  type LiveShareCatalogContext,
  type LiveShareGateway,
  type LiveShareStats,
  type PeerBotRpcRequestOptions,
  type PeerBotSummary,
  type PeerDeviceLiveState,
  type PeerRpcRequestOptions,
  type PeerRpcResult,
  type PeerSearchFanOutResult,
  type PeerSessionSummary,
  type PeerStreamCallbacks,
  type PeerStreamHandle,
  type PeerWorkspaceSummary,
  type ShareCatalogDelta,
  type ShareCatalogSnapshot,
  type ShareEvictPayload,
  type TunnelStreamInboundFrame,
} from './types.js';

export interface LiveShareServiceDeps {
  devicesService: DevicesService;
  now?: () => number;
  offlineGraceMs?: number;
  maxCatalogPayloadBytes?: number;
  maxWorkspacesPerMachine?: number;
  maxSessionsPerMachine?: number;
  maxBotsPerMachine?: number;
  maxConcurrentStreamsPerTunnel?: number;
  maxStreamOutboxBytes?: number;
  orphanSweeperIntervalMs?: number;
  searchFanOutTimeoutMs?: number;
  isDownstreamAlive?: (downstreamId: string) => boolean;
}

interface BotEventSubscription {
  ownerUserId: string;
  spaceId: string;
  downstreamId: string;
  listener: (event: BotEventsChangedPayload) => void;
}

interface CatalogChangeSubscription {
  ownerUserId: string;
  spaceId: string;
  downstreamId: string;
  listener: (event: CatalogChangeEvent) => void;
}

const SOURCE_ONLY_DELETE_METHODS: ReadonlySet<string> = new Set([
  'session/delete',
  'session.delete',
  'host.session.delete',
  'workspace/delete',
  'workspace.delete',
  'host.workspace.delete',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function stripUntrustedIdentityFields(params: Record<string, unknown>): Record<string, unknown> {
  const sanitized: Record<string, unknown> = { ...params };
  // Never trust client-supplied identity fields on forwarded tunnel RPC params
  delete sanitized.actorUserId;
  delete sanitized.executionOwnerId;
  return sanitized;
}

function extractSearchQuery(payload: Record<string, unknown>): string {
  const args = isRecord(payload.args) ? payload.args : payload;
  const req = isRecord(args.request) ? args.request : args;
  for (const raw of [req.query, req.q, args.query, args.q, payload.query, payload.q]) {
    if (typeof raw === 'string' && raw.trim()) return raw.trim().toLowerCase();
  }
  return '';
}

function attachProvenanceToBotResult(
  value: unknown,
  provenance: {
    shareSource: 'live-peer';
    originMachineId: string;
    originDeviceId: string;
    originHostName: string;
    originPlatform: string;
  },
  botMethod: string,
): unknown {
  if (botMethod !== 'bots.list' && botMethod !== 'bots.roster' && botMethod !== 'bots.get') {
    return value;
  }
  const enrichBot = (item: unknown): unknown =>
    isRecord(item) ? { ...item, hostKind: 'device-shared', ...provenance } : item;

  if (Array.isArray(value)) {
    return value.map(enrichBot);
  }
  if (isRecord(value)) {
    if (Array.isArray(value.bots)) {
      return { ...value, bots: value.bots.map(enrichBot) };
    }
    if (Array.isArray(value.items)) {
      return { ...value, items: value.items.map(enrichBot) };
    }
    if (botMethod === 'bots.get') {
      return enrichBot(value);
    }
  }
  return value;
}

export class LiveShareService implements LiveShareGateway {
  readonly catalogStore: LiveShareCatalogStore;
  readonly streamRouter: LiveShareStreamRouter;
  private readonly devicesService: DevicesService;
  private readonly now: () => number;
  private readonly searchFanOutTimeoutMs: number;
  private readonly botSubscribers = new Set<BotEventSubscription>();
  private readonly catalogSubscribers = new Set<CatalogChangeSubscription>();

  constructor(deps: LiveShareServiceDeps) {
    this.devicesService = deps.devicesService;
    this.now = deps.now ?? (() => Date.now());
    this.searchFanOutTimeoutMs =
      deps.searchFanOutTimeoutMs ?? LIVE_SHARE_QUOTAS.searchFanOutTimeoutMs;

    this.catalogStore = new LiveShareCatalogStore({
      now: this.now,
      offlineGraceMs: deps.offlineGraceMs,
      maxCatalogPayloadBytes: deps.maxCatalogPayloadBytes,
      maxWorkspacesPerMachine: deps.maxWorkspacesPerMachine,
      maxSessionsPerMachine: deps.maxSessionsPerMachine,
      maxBotsPerMachine: deps.maxBotsPerMachine,
      onCatalogChange: (event) => this.dispatchCatalogChange(event),
      onGraceExpired: (evicted) => {
        this.streamRouter.terminateDeviceStreams(evicted.deviceId, {
          sendCancelUpstream: false,
          reason: 'grace-expired',
        });
        this.emitBotOfflineEvent(
          evicted.ownerUserId,
          evicted.spaceId,
          evicted.machineId,
          evicted.deviceId,
        );
      },
    });

    this.streamRouter = new LiveShareStreamRouter({
      sendTunnelFrame: (deviceId, frame) =>
        this.devicesService.registry.sendFrameToDevice(
          deviceId,
          frame as unknown as Record<string, unknown>,
        ),
      getTunnelBufferedAmount: (deviceId) =>
        this.devicesService.registry.getSocketBufferedAmount(deviceId),
      isDownstreamAlive: deps.isDownstreamAlive,
      maxConcurrentStreamsPerTunnel: deps.maxConcurrentStreamsPerTunnel,
      maxStreamOutboxBytes: deps.maxStreamOutboxBytes,
      orphanSweeperIntervalMs: deps.orphanSweeperIntervalMs,
      now: this.now,
    });
  }

  private dispatchCatalogChange(event: CatalogChangeEvent): void {
    for (const sub of Array.from(this.catalogSubscribers)) {
      if (sub.ownerUserId !== event.ownerUserId || sub.spaceId !== event.spaceId) continue;
      try {
        sub.listener(event);
      } catch {
        // Isolate per-subscriber error
      }
    }
  }

  private emitBotOfflineEvent(
    ownerUserId: string,
    spaceId: string,
    machineId: string,
    deviceId?: string,
  ): void {
    const payload: BotEventsChangedPayload = {
      type: 'bots:changed',
      originMachineId: machineId,
      ...(deviceId ? { originDeviceId: deviceId } : {}),
      offlineMachineId: machineId,
      ts: this.now(),
    };
    this.dispatchBotEvent(ownerUserId, spaceId, payload);
  }

  private dispatchBotEvent(
    ownerUserId: string,
    spaceId: string,
    payload: BotEventsChangedPayload,
  ): void {
    for (const sub of Array.from(this.botSubscribers)) {
      if (sub.ownerUserId !== ownerUserId || sub.spaceId !== spaceId) continue;
      try {
        sub.listener(payload);
      } catch {
        // Isolate per-subscriber error
      }
    }
  }

  private assertAccountHubAccess(actorUserId: string, spaceId: string): boolean {
    const hubSpaceId = this.devicesService.resolveVerifiedAccountHubSpaceId(actorUserId);
    return Boolean(hubSpaceId && hubSpaceId === spaceId);
  }

  private resolveOnlineTarget(
    actorUserId: string,
    spaceId: string,
    machineId: string,
  ): {
    online: true;
    deviceId: string;
    machineId: string;
    hostName: string;
    platform: string;
  } | {
    online: false;
    hostName?: string;
  } {
    if (!isValidMachineId(machineId)) {
      return { online: false };
    }
    const peerState = this.catalogStore.getPeerState(actorUserId, machineId);
    const conn = this.devicesService.registry.getConnectionByMachineId(
      actorUserId,
      machineId,
      spaceId,
    );
    const hostName = peerState?.hostName || conn?.hostName;
    if (!conn || conn.socket.readyState !== 1 || !conn.cloudShareEnabled) {
      return { online: false, hostName };
    }
    if (peerState && (!peerState.enabled || !peerState.online || peerState.spaceId !== spaceId)) {
      return { online: false, hostName };
    }
    return {
      online: true,
      deviceId: conn.deviceId,
      machineId,
      hostName: hostName || conn.deviceId,
      platform: peerState?.platform || conn.platform || 'unknown',
    };
  }

  syncCatalog(
    ctx: LiveShareCatalogContext,
    snapshot: ShareCatalogSnapshot,
    rawByteLength?: number,
  ): PeerDeviceLiveState {
    const state = this.catalogStore.syncCatalog(ctx, snapshot, rawByteLength);
    if (state.bots.length > 0) {
      this.dispatchBotEvent(ctx.ownerUserId, ctx.spaceId, {
        type: 'bots:changed',
        originMachineId: state.machineId,
        originDeviceId: state.deviceId,
        offlineMachineId: null,
        ts: this.now(),
      });
    }
    return state;
  }

  applyCatalogDelta(
    ctx: LiveShareCatalogContext,
    delta: ShareCatalogDelta,
  ): PeerDeviceLiveState | null {
    const state = this.catalogStore.applyCatalogDelta(ctx, delta);
    if (
      state &&
      (delta.botsChanged ||
        (delta.botsUpsert && delta.botsUpsert.length > 0) ||
        (delta.botsRemove && delta.botsRemove.length > 0))
    ) {
      this.dispatchBotEvent(ctx.ownerUserId, ctx.spaceId, {
        type: 'bots:changed',
        originMachineId: state.machineId,
        originDeviceId: state.deviceId,
        offlineMachineId: null,
        ts: delta.tsMs || this.now(),
      });
    }
    return state;
  }

  applyEviction(ctx: LiveShareCatalogContext, eviction: ShareEvictPayload): void {
    const result = this.catalogStore.applyEviction(ctx, eviction);
    if (result.localSessionIds.length > 0) {
      this.streamRouter.evictSessionStreams(ctx.deviceId, new Set(result.localSessionIds));
    }
    if (result.prefixedBotIds.length > 0) {
      this.dispatchBotEvent(ctx.ownerUserId, ctx.spaceId, {
        type: 'bots:changed',
        originMachineId: eviction.machineId,
        originDeviceId: ctx.deviceId,
        offlineMachineId: null,
        ts: this.now(),
      });
    }
  }

  evictDevice(deviceId: string, options?: { reason?: string; immediate?: boolean }): void {
    const reason = options?.reason ?? 'evicted';
    const evicted = this.catalogStore.evictDevice(deviceId);
    this.streamRouter.terminateDeviceStreams(deviceId, {
      sendCancelUpstream: true,
      reason,
    });
    if (evicted) {
      this.emitBotOfflineEvent(evicted.ownerUserId, evicted.spaceId, evicted.machineId, deviceId);
    }
  }

  evictMachine(
    ownerUserId: string,
    machineId: string,
    options?: { reason?: string; immediate?: boolean },
  ): void {
    const reason = options?.reason ?? 'evicted';
    const evicted = this.catalogStore.evictMachine(ownerUserId, machineId);
    const conn = this.devicesService.registry.getConnectionByMachineId(ownerUserId, machineId);
    const deviceId = evicted?.deviceId ?? conn?.deviceId;
    if (deviceId) {
      this.streamRouter.terminateDeviceStreams(deviceId, {
        sendCancelUpstream: true,
        reason,
      });
    }
    if (evicted) {
      this.emitBotOfflineEvent(evicted.ownerUserId, evicted.spaceId, evicted.machineId, deviceId);
    }
  }

  handleGoingOffline(ctx: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId?: string;
    reason?: string;
  }): void {
    const evicted = this.catalogStore.handleGoingOffline(ctx);
    this.streamRouter.terminateDeviceStreams(ctx.deviceId, {
      sendCancelUpstream: true,
      reason: ctx.reason ?? 'going-offline',
    });
    const machineId = evicted?.machineId ?? ctx.machineId;
    if (machineId) {
      this.emitBotOfflineEvent(ctx.ownerUserId, ctx.spaceId, machineId, ctx.deviceId);
    }
  }

  handleUnexpectedDisconnect(ctx: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId?: string;
    graceMs?: number;
  }): void {
    // Active streams on the dead socket cannot deliver more items; terminate them cleanly
    // while keeping RAM catalog intact across the grace window to prevent sidebar flicker.
    this.catalogStore.handleUnexpectedDisconnect(ctx);
  }

  cancelOfflineGrace(ownerUserId: string, machineId: string): void {
    const existing = this.catalogStore.getPeerState(ownerUserId, machineId);
    const wasInGrace = Boolean(existing?.graceTimerActive);
    this.catalogStore.cancelOfflineGrace(ownerUserId, machineId);
    if (wasInGrace && existing?.deviceId) {
      // Previous socket died during unexpected disconnect; clear any dead-socket streams
      // so downstream clients re-open cleanly against the new tunnel with zero leaked slots.
      this.streamRouter.terminateDeviceStreams(existing.deviceId, {
        sendCancelUpstream: false,
        reason: 'tunnel-reconnected',
      });
    }
  }

  getPeerState(ownerUserId: string, machineId: string): PeerDeviceLiveState | null {
    return this.catalogStore.getPeerState(ownerUserId, machineId);
  }

  listAggregatedWorkspaces(ownerUserId: string, spaceId: string): PeerWorkspaceSummary[] {
    if (!this.assertAccountHubAccess(ownerUserId, spaceId)) return [];
    return this.catalogStore.listAggregatedWorkspaces(ownerUserId, spaceId);
  }

  listAggregatedSessions(
    ownerUserId: string,
    spaceId: string,
  ): {
    sessions: PeerSessionSummary[];
    pinnedSessionIds: string[];
    archivedSessionIds: string[];
    remoteScratchCwds: string[];
  } {
    if (!this.assertAccountHubAccess(ownerUserId, spaceId)) {
      return { sessions: [], pinnedSessionIds: [], archivedSessionIds: [], remoteScratchCwds: [] };
    }
    return this.catalogStore.listAggregatedSessions(ownerUserId, spaceId);
  }

  listAggregatedBots(ownerUserId: string, spaceId: string): PeerBotSummary[] {
    if (!this.assertAccountHubAccess(ownerUserId, spaceId)) return [];
    return this.catalogStore.listAggregatedBots(ownerUserId, spaceId);
  }

  async routePeerRpc(options: PeerRpcRequestOptions): Promise<PeerRpcResult> {
    const method = options.method.trim();
    if (!this.assertAccountHubAccess(options.actorUserId, options.spaceId)) {
      return {
        ok: false,
        machineId: options.machineId,
        error: {
          code: 'RBAC_SPACE_ACCESS_DENIED',
          message: 'Live peer routing is only permitted on your verified personal Account Hub space',
        },
      };
    }

    if (SOURCE_ONLY_DELETE_METHODS.has(method)) {
      return {
        ok: false,
        machineId: options.machineId,
        error: {
          code: LIVE_PEER_DELETE_SOURCE_ONLY_CODE,
          message: 'Deleting shared live-peer sessions or workspaces is only permitted on the source device',
        },
      };
    }

    if (!isLiveShareRpcMethod(method)) {
      return {
        ok: false,
        machineId: options.machineId,
        error: {
          code: 'DEVICE_TRUST_DENIED',
          message: `Method ${method} is not allowed on live peer targets`,
        },
      };
    }

    let permissionTier: ReturnType<typeof resolveDeviceMethodTier>;
    try {
      permissionTier = resolveDeviceMethodTier(method);
    } catch (err) {
      return {
        ok: false,
        machineId: options.machineId,
        error: {
          code: err instanceof AppError ? err.code : 'DEVICE_TRUST_DENIED',
          message: err instanceof Error ? err.message : `Method ${method} is not allowed`,
        },
      };
    }

    const target = this.resolveOnlineTarget(options.actorUserId, options.spaceId, options.machineId);
    if (!target.online) {
      return {
        ok: false,
        machineId: options.machineId,
        hostName: target.hostName,
        error: makePeerOfflineErrorPayload(options.machineId, target.hostName),
      };
    }

    const strippedParams = stripUntrustedIdentityFields(
      stripPeerEntityIds(options.params ?? {}, options.machineId, { mode: 'session' }),
    );

    try {
      const rawValue = await this.devicesService.registry.dispatchRpc({
        deviceId: target.deviceId,
        spaceId: options.spaceId,
        actorUserId: options.actorUserId, // Server-authoritative JWT actorUserId
        executionOwnerId: options.actorUserId,
        permissionTier,
        method,
        params: strippedParams,
        timeoutMs: options.timeoutMs,
        signal: options.signal,
      });

      const prefixedValue = prefixPeerEntityIds(rawValue, options.machineId, { mode: 'session' });
      return {
        ok: true,
        value: prefixedValue,
        deviceId: target.deviceId,
        machineId: options.machineId,
        hostName: target.hostName,
      };
    } catch (err) {
      if (err instanceof AppError) {
        if (err.code === 'DEVICE_OFFLINE' || err.code === 'peer/offline' || err.code === 'PEER_OFFLINE') {
          return {
            ok: false,
            deviceId: target.deviceId,
            machineId: options.machineId,
            hostName: target.hostName,
            error: makePeerOfflineErrorPayload(options.machineId, target.hostName),
          };
        }
        return {
          ok: false,
          deviceId: target.deviceId,
          machineId: options.machineId,
          hostName: target.hostName,
          error: {
            code: err.code,
            message: err.message,
            details: err.details,
            retryable: err.retryable,
          },
        };
      }
      return {
        ok: false,
        deviceId: target.deviceId,
        machineId: options.machineId,
        hostName: target.hostName,
        error: {
          code: 'INTERNAL_ERROR',
          message: err instanceof Error ? err.message : 'Peer RPC failed',
        },
      };
    }
  }

  async routePeerBotRpc(options: PeerBotRpcRequestOptions): Promise<PeerRpcResult> {
    const botMethod = options.botMethod.trim();
    const classification = classifyPeerBotMethod(botMethod);
    if (classification === 'blocked' || classification === 'unknown') {
      return {
        ok: false,
        machineId: options.machineId,
        error: {
          code: 'DSH_BOTS_METHOD_FORBIDDEN',
          message: `Bot method ${botMethod || '(empty)'} is forbidden on live peer targets`,
        },
      };
    }

    if (!this.assertAccountHubAccess(options.actorUserId, options.spaceId)) {
      return {
        ok: false,
        machineId: options.machineId,
        error: {
          code: 'RBAC_SPACE_ACCESS_DENIED',
          message: 'Live peer bot routing is only permitted on your verified personal Account Hub space',
        },
      };
    }

    const target = this.resolveOnlineTarget(options.actorUserId, options.spaceId, options.machineId);
    if (!target.online) {
      return {
        ok: false,
        machineId: options.machineId,
        hostName: target.hostName,
        error: makePeerOfflineErrorPayload(options.machineId, target.hostName),
      };
    }

    const tunnelMethod = classification === 'mutate' ? 'host.dshBots.mutate' : 'host.dshBots.read';
    const permissionTier = classification === 'mutate' ? 'run' : 'read-only';
    const strippedParams = stripUntrustedIdentityFields(
      stripPeerEntityIds(options.params ?? {}, options.machineId, { mode: 'bot' }),
    );

    try {
      const rawValue = await this.devicesService.registry.dispatchRpc({
        deviceId: target.deviceId,
        spaceId: options.spaceId,
        actorUserId: options.actorUserId, // Server-authoritative JWT actorUserId
        executionOwnerId: options.actorUserId,
        permissionTier,
        method: tunnelMethod,
        params: {
          method: botMethod,
          params: strippedParams,
        },
        timeoutMs: options.timeoutMs,
      });

      const prefixedValue = prefixPeerEntityIds(rawValue, options.machineId, { mode: 'bot' });
      const enrichedValue = attachProvenanceToBotResult(
        prefixedValue,
        {
          shareSource: 'live-peer',
          originMachineId: target.machineId,
          originDeviceId: target.deviceId,
          originHostName: target.hostName,
          originPlatform: target.platform,
        },
        botMethod,
      );

      return {
        ok: true,
        value: enrichedValue,
        deviceId: target.deviceId,
        machineId: options.machineId,
        hostName: target.hostName,
      };
    } catch (err) {
      if (err instanceof AppError) {
        if (err.code === 'DEVICE_OFFLINE' || err.code === 'peer/offline' || err.code === 'PEER_OFFLINE') {
          return {
            ok: false,
            deviceId: target.deviceId,
            machineId: options.machineId,
            hostName: target.hostName,
            error: makePeerOfflineErrorPayload(options.machineId, target.hostName),
          };
        }
        return {
          ok: false,
          deviceId: target.deviceId,
          machineId: options.machineId,
          hostName: target.hostName,
          error: {
            code: err.code,
            message: err.message,
            details: err.details,
            retryable: err.retryable,
          },
        };
      }
      return {
        ok: false,
        deviceId: target.deviceId,
        machineId: options.machineId,
        hostName: target.hostName,
        error: {
          code: 'INTERNAL_ERROR',
          message: err instanceof Error ? err.message : 'Peer bot RPC failed',
        },
      };
    }
  }

  async fanOutSessionSearch(options: {
    actorUserId: string;
    spaceId: string;
    payload: Record<string, unknown>;
    timeoutMs?: number;
  }): Promise<PeerSearchFanOutResult> {
    if (!this.assertAccountHubAccess(options.actorUserId, options.spaceId)) {
      return { items: [], partial: false, timedOutDevices: [] };
    }

    const onlinePeers = this.catalogStore.listOnlinePeerStates(
      options.actorUserId,
      options.spaceId,
    );
    if (onlinePeers.length === 0) {
      return { items: [], partial: false, timedOutDevices: [] };
    }

    const budgetMs = Math.max(
      100,
      Math.min(5_000, options.timeoutMs ?? this.searchFanOutTimeoutMs),
    );
    const query = extractSearchQuery(options.payload);
    const items: unknown[] = [];
    const timedOutDevices: string[] = [];

    const tasks = onlinePeers.map(async (peer) => {
      const conn = this.devicesService.registry.getConnectionByMachineId(
        options.actorUserId,
        peer.machineId,
        options.spaceId,
      );
      if (!conn || !conn.cloudShareEnabled) return;

      const provenance = {
        shareSource: 'live-peer' as const,
        originMachineId: peer.machineId,
        originDeviceId: peer.deviceId,
        originHostName: peer.hostName,
        originPlatform: peer.platform,
      };

      try {
        const res = await this.devicesService.registry.dispatchRpc({
          deviceId: conn.deviceId,
          spaceId: options.spaceId,
          actorUserId: options.actorUserId,
          executionOwnerId: options.actorUserId,
          permissionTier: 'read-only',
          method: 'host.session.search',
          params: stripUntrustedIdentityFields(options.payload),
          timeoutMs: budgetMs,
        });
        const rawHits = Array.isArray(res)
          ? res
          : isRecord(res) && Array.isArray(res.items)
            ? res.items
            : [];
        for (const hit of rawHits) {
          const prefixed = prefixPeerEntityIds(hit, peer.machineId, { mode: 'session' });
          items.push(isRecord(prefixed) ? { ...prefixed, ...provenance } : prefixed);
        }
      } catch (err) {
        if (err instanceof AppError && err.status === 504) {
          timedOutDevices.push(peer.machineId);
          return;
        }
        // Fallback to in-RAM session catalog metadata filtering if peer doesn't implement host.session.search
        if (err instanceof AppError && err.code === 'DEVICE_TRUST_DENIED' && query) {
          for (const sess of peer.sessions) {
            const haystack = JSON.stringify(sess).toLowerCase();
            if (haystack.includes(query)) {
              items.push({ ...sess, ...provenance });
            }
          }
        }
      }
    });

    await Promise.allSettled(tasks);
    return {
      items,
      partial: timedOutDevices.length > 0,
      timedOutDevices,
    };
  }

  openPeerStream(
    options: {
      actorUserId: string;
      spaceId: string;
      machineId: string;
      downstreamId: string;
      endpoint: AllowedStreamEndpoint | string;
      payload?: Record<string, unknown>;
      streamId?: string;
    },
    callbacks: PeerStreamCallbacks,
  ): PeerStreamHandle {
    if (!this.assertAccountHubAccess(options.actorUserId, options.spaceId)) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Live peer streams are only permitted on your verified personal Account Hub space',
      });
    }

    const target = this.resolveOnlineTarget(options.actorUserId, options.spaceId, options.machineId);
    if (!target.online) {
      const offline = makePeerOfflineErrorPayload(options.machineId, target.hostName);
      throw new AppError({
        code: 'peer/offline',
        status: 503,
        message: offline.message,
        details: offline.details,
      });
    }

    return this.streamRouter.openStream(
      {
        ownerUserId: options.actorUserId,
        spaceId: options.spaceId,
        machineId: options.machineId,
        deviceId: target.deviceId,
        hostName: target.hostName,
        downstreamId: options.downstreamId,
        endpoint: options.endpoint,
        payload: options.payload,
        streamId: options.streamId,
      },
      callbacks,
    );
  }

  cancelPeerStream(streamId: string, reason?: string): void {
    this.streamRouter.cancelStream(streamId, reason);
  }

  closeDownstreamSocket(downstreamId: string, reason?: string): void {
    this.streamRouter.closeDownstreamSocket(downstreamId, reason);
    this.unsubscribeBotEvents(downstreamId);
    for (const sub of Array.from(this.catalogSubscribers)) {
      if (sub.downstreamId === downstreamId) {
        this.catalogSubscribers.delete(sub);
      }
    }
  }

  handleTunnelStreamFrame(deviceId: string, frame: TunnelStreamInboundFrame): void {
    this.streamRouter.handleTunnelStreamFrame(deviceId, frame);
  }

  subscribeBotEvents(
    ownerUserId: string,
    spaceId: string,
    downstreamId: string,
    listener: (event: BotEventsChangedPayload) => void,
  ): () => void {
    const sub: BotEventSubscription = { ownerUserId, spaceId, downstreamId, listener };
    this.botSubscribers.add(sub);
    return () => {
      this.botSubscribers.delete(sub);
    };
  }

  unsubscribeBotEvents(downstreamId: string): void {
    for (const sub of Array.from(this.botSubscribers)) {
      if (sub.downstreamId === downstreamId) {
        this.botSubscribers.delete(sub);
      }
    }
  }

  notifyBotEventsChanged(
    ownerUserId: string,
    spaceId: string,
    machineId: string,
    event: Record<string, unknown>,
    deviceId?: string,
  ): void {
    if (!isValidMachineId(machineId)) return;
    const prefixedEvent = prefixPeerEntityIds(event, machineId, { mode: 'bot' });
    const payload: BotEventsChangedPayload = {
      ...prefixedEvent,
      type:
        typeof prefixedEvent.type === 'string' && prefixedEvent.type.trim()
          ? prefixedEvent.type.trim()
          : 'bots:changed',
      originMachineId: machineId,
      ...(deviceId ? { originDeviceId: deviceId } : {}),
      ...(typeof prefixedEvent.botId === 'string' ? { botId: prefixedEvent.botId } : {}),
      offlineMachineId:
        typeof prefixedEvent.offlineMachineId === 'string'
          ? prefixedEvent.offlineMachineId
          : null,
      ts: typeof prefixedEvent.ts === 'number' ? prefixedEvent.ts : this.now(),
      event: prefixedEvent,
    };
    this.dispatchBotEvent(ownerUserId, spaceId, payload);
  }

  subscribeCatalogChanges(
    ownerUserId: string,
    spaceId: string,
    downstreamId: string,
    listener: (event: CatalogChangeEvent) => void,
  ): () => void {
    const sub: CatalogChangeSubscription = { ownerUserId, spaceId, downstreamId, listener };
    this.catalogSubscribers.add(sub);
    return () => {
      this.catalogSubscribers.delete(sub);
    };
  }

  getStats(): LiveShareStats {
    const cat = this.catalogStore.getStats();
    return {
      connectedMachines: cat.connectedMachines,
      totalWorkspaces: cat.totalWorkspaces,
      totalSessions: cat.totalSessions,
      totalBots: cat.totalBots,
      activeStreams: this.streamRouter.getActiveCount(),
      botSubscribers: this.botSubscribers.size,
      catalogSubscribers: this.catalogSubscribers.size,
      graceTimersPending: cat.graceTimersPending,
    };
  }

  close(): void {
    this.streamRouter.close();
    this.catalogStore.close();
    this.botSubscribers.clear();
    this.catalogSubscribers.clear();
  }
}

export function createLiveShareService(deps: LiveShareServiceDeps): LiveShareService {
  return new LiveShareService(deps);
}
