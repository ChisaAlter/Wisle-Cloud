/**
 * Plane A Ephemeral Process-RAM Catalog Store.
 *
 * NON-NEGOTIABLE INVARIANT:
 * - 100% ephemeral process RAM bound to active outbound Desktop WSS tunnels.
 * - ZERO database writes, ZERO disk writes, ZERO persistent stores.
 * - Enforces LIVE_SHARE_QUOTAS (512 KiB payload, 200 workspaces, 2000 sessions, 200 bots per machine).
 * - Losslessly prefixes all live-peer entities with `peer~<machineId>~` via `src/shared/peer-id.ts`
 *   (NEVER `.split('~')`) and attaches mandatory provenance (`shareSource: 'live-peer'`, etc.).
 */

import { AppError } from '../../shared/errors.js';
import {
  formatPeerId,
  isValidMachineId,
  parsePeerId,
  prefixPeerEntityIds,
} from '../../shared/peer-id.js';
import {
  DEFAULT_SHARE_CAPABILITIES,
  LIVE_SHARE_QUOTAS,
  type CatalogChangeEvent,
  type LiveShareCatalogContext,
  type PeerBotSummary,
  type PeerDeviceLiveState,
  type PeerSessionSummary,
  type PeerWorkspaceSummary,
  type ShareCapability,
  type ShareCatalogDelta,
  type ShareCatalogSnapshot,
  type ShareEvictPayload,
} from './types.js';

export interface CatalogStoreOptions {
  now?: () => number;
  offlineGraceMs?: number;
  maxCatalogPayloadBytes?: number;
  maxWorkspacesPerMachine?: number;
  maxSessionsPerMachine?: number;
  maxBotsPerMachine?: number;
  onCatalogChange?: (event: CatalogChangeEvent) => void;
  onGraceExpired?: (evicted: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId: string;
    hostName: string;
  }) => void;
}

interface InternalMachineEntry {
  ownerUserId: string;
  spaceId: string;
  deviceId: string;
  machineId: string;
  hostName: string;
  platform: string;
  scratchCwd: string | null;
  enabled: boolean;
  shareCapabilities: ShareCapability[];
  online: boolean;
  graceTimerActive: boolean;
  truncated: boolean;
  generatedAtMs: number;
  updatedAtMs: number;
  workspaces: Map<string, PeerWorkspaceSummary>; // keyed by raw local workspaceId
  sessions: Map<string, PeerSessionSummary>; // keyed by raw local sessionId
  bots: Map<string, PeerBotSummary>; // keyed by raw local botId
  pinnedSessionIds: Set<string>; // raw local sessionIds
  archivedSessionIds: Set<string>; // raw local sessionIds
}

function cleanStr(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function makeMachineKey(ownerUserId: string, machineId: string): string {
  return `${ownerUserId}\0${machineId}`;
}

function extractRawLocalId(raw: unknown, machineId: string): string {
  const s = cleanStr(raw);
  if (!s) return '';
  const parsed = parsePeerId(s);
  if (parsed && parsed.machineId === machineId) {
    return parsed.localRawId;
  }
  return s;
}

function extractSessionUpdatedAtMs(session: Record<string, unknown>): number {
  for (const raw of [
    session.updatedAtMs,
    session.updatedAt,
    session.lastActivityAtMs,
    session.createdAtMs,
    session.createdAt,
  ]) {
    if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
    if (typeof raw === 'string' && raw.trim()) {
      const parsed = Date.parse(raw);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return 0;
}

function buildProvenance(meta: {
  machineId: string;
  deviceId: string;
  hostName: string;
  platform: string;
}) {
  return {
    shareSource: 'live-peer' as const,
    originMachineId: meta.machineId,
    originDeviceId: meta.deviceId,
    originHostName: meta.hostName,
    originPlatform: meta.platform,
  };
}

function formatWorkspaceEntry(
  raw: PeerWorkspaceSummary,
  meta: { machineId: string; deviceId: string; hostName: string; platform: string },
  allowedLocalSessionIds?: ReadonlySet<string>,
): { localId: string; summary: PeerWorkspaceSummary } | null {
  const localId = extractRawLocalId(raw.workspaceId ?? raw.id, meta.machineId);
  if (!localId) return null;
  const prefixedWorkspaceId = formatPeerId(meta.machineId, localId);
  const rawSessionIds = Array.isArray(raw.sessionIds) ? raw.sessionIds : [];
  const prefixedSessionIds: string[] = [];
  for (const sid of rawSessionIds) {
    const localSid = extractRawLocalId(sid, meta.machineId);
    if (!localSid) continue;
    if (allowedLocalSessionIds && !allowedLocalSessionIds.has(localSid)) continue;
    prefixedSessionIds.push(formatPeerId(meta.machineId, localSid));
  }
  const gitRemoteKey = cleanStr(raw.gitRemoteKey);
  const createdAt = cleanStr(raw.createdAt);
  const updatedAt = cleanStr(raw.updatedAt);
  const summary: PeerWorkspaceSummary = {
    ...raw,
    workspaceId: prefixedWorkspaceId,
    ...(typeof raw.id === 'string' ? { id: prefixedWorkspaceId } : {}),
    ...(gitRemoteKey ? { gitRemoteKey } : {}),
    ...(createdAt ? { createdAt } : {}),
    ...(updatedAt ? { updatedAt } : {}),
    sessionIds: prefixedSessionIds,
    ...buildProvenance(meta),
  };
  return { localId, summary };
}

function mergePeerSessionUpdate(
  prev: PeerSessionSummary | undefined,
  next: PeerSessionSummary,
): PeerSessionSummary {
  if (!prev) return next;
  const prevProj =
    prev.projections && typeof prev.projections === 'object' && !Array.isArray(prev.projections)
      ? (prev.projections as Record<string, unknown>)
      : null;
  const nextProj =
    next.projections && typeof next.projections === 'object' && !Array.isArray(next.projections)
      ? (next.projections as Record<string, unknown>)
      : null;
  let mergedProjections: Record<string, unknown> | undefined;
  if (prevProj || nextProj) {
    const prevVals =
      prevProj?.values && typeof prevProj.values === 'object' && !Array.isArray(prevProj.values)
        ? (prevProj.values as Record<string, unknown>)
        : {};
    const nextVals =
      nextProj?.values && typeof nextProj.values === 'object' && !Array.isArray(nextProj.values)
        ? (nextProj.values as Record<string, unknown>)
        : {};
    mergedProjections = {
      ...(prevProj ?? {}),
      ...(nextProj ?? {}),
      values: {
        ...prevVals,
        ...nextVals,
      },
    };
  }
  return {
    ...prev,
    ...next,
    ...(mergedProjections ? { projections: mergedProjections } : {}),
  };
}

function setsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

function formatSessionEntry(
  raw: PeerSessionSummary,
  meta: {
    machineId: string;
    deviceId: string;
    hostName: string;
    platform: string;
    scratchCwd: string | null;
  },
): { localId: string; summary: PeerSessionSummary } | null {
  const localId = extractRawLocalId(raw.sessionId ?? raw.id, meta.machineId);
  if (!localId) return null;
  const prefixed = prefixPeerEntityIds(raw, meta.machineId, { mode: 'session' });
  const prefixedSessionId = formatPeerId(meta.machineId, localId);
  const updatedAtMs = extractSessionUpdatedAtMs(raw);
  const hasScratch =
    Boolean(raw.isScratch) ||
    (Boolean(meta.scratchCwd) && cleanStr(raw.cwd) === meta.scratchCwd);
  const summary: PeerSessionSummary = {
    ...prefixed,
    sessionId: prefixedSessionId,
    ...(typeof raw.id === 'string' ? { id: prefixedSessionId } : {}),
    ...(updatedAtMs > 0 ? { updatedAtMs } : {}),
    ...(hasScratch
      ? {
          isScratch: true,
          ...(cleanStr(raw.scratchCwd) || meta.scratchCwd
            ? { scratchCwd: cleanStr(raw.scratchCwd) || meta.scratchCwd || undefined }
            : {}),
        }
      : {}),
    ...buildProvenance(meta),
  };
  return { localId, summary };
}

function formatBotEntry(
  raw: PeerBotSummary,
  meta: { machineId: string; deviceId: string; hostName: string; platform: string },
): { localId: string; summary: PeerBotSummary } | null {
  const localId = extractRawLocalId(raw.id ?? raw.botId, meta.machineId);
  if (!localId) return null;
  const prefixed = prefixPeerEntityIds(raw, meta.machineId, { mode: 'bot' });
  const prefixedBotId = formatPeerId(meta.machineId, localId);
  const summary: PeerBotSummary = {
    ...prefixed,
    id: prefixedBotId,
    botId: prefixedBotId,
    hostKind: 'device-shared',
    ...buildProvenance(meta),
  };
  return { localId, summary };
}

export class LiveShareCatalogStore {
  private readonly entries = new Map<string, InternalMachineEntry>();
  private readonly keyByDeviceId = new Map<string, string>();
  private readonly graceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly now: () => number;
  private readonly offlineGraceMs: number;
  private readonly maxCatalogPayloadBytes: number;
  private readonly maxWorkspacesPerMachine: number;
  private readonly maxSessionsPerMachine: number;
  private readonly maxBotsPerMachine: number;
  private readonly onCatalogChange?: (event: CatalogChangeEvent) => void;
  private readonly onGraceExpired?: CatalogStoreOptions['onGraceExpired'];

  constructor(options: CatalogStoreOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.offlineGraceMs = options.offlineGraceMs ?? LIVE_SHARE_QUOTAS.offlineGraceMs;
    this.maxCatalogPayloadBytes =
      options.maxCatalogPayloadBytes ?? LIVE_SHARE_QUOTAS.maxCatalogPayloadBytes;
    this.maxWorkspacesPerMachine =
      options.maxWorkspacesPerMachine ?? LIVE_SHARE_QUOTAS.maxWorkspacesPerMachine;
    this.maxSessionsPerMachine =
      options.maxSessionsPerMachine ?? LIVE_SHARE_QUOTAS.maxSessionsPerMachine;
    this.maxBotsPerMachine = options.maxBotsPerMachine ?? LIVE_SHARE_QUOTAS.maxBotsPerMachine;
    this.onCatalogChange = options.onCatalogChange;
    this.onGraceExpired = options.onGraceExpired;
  }

  private emitChange(event: CatalogChangeEvent): void {
    try {
      this.onCatalogChange?.(event);
    } catch {
      // Isolate subscriber callback errors from RAM catalog updates
    }
  }

  private clearGraceTimer(key: string): void {
    const timer = this.graceTimers.get(key);
    if (timer) {
      clearTimeout(timer);
      this.graceTimers.delete(key);
    }
  }

  private materializeState(entry: InternalMachineEntry): PeerDeviceLiveState {
    return {
      ownerUserId: entry.ownerUserId,
      spaceId: entry.spaceId,
      deviceId: entry.deviceId,
      machineId: entry.machineId,
      hostName: entry.hostName,
      platform: entry.platform,
      scratchCwd: entry.scratchCwd,
      enabled: entry.enabled,
      shareCapabilities: [...entry.shareCapabilities],
      online: entry.online,
      graceTimerActive: entry.graceTimerActive,
      truncated: entry.truncated,
      generatedAtMs: entry.generatedAtMs,
      updatedAtMs: entry.updatedAtMs,
      workspaces: Array.from(entry.workspaces.values()),
      sessions: Array.from(entry.sessions.values()),
      bots: Array.from(entry.bots.values()),
      pinnedSessionIds: Array.from(entry.pinnedSessionIds).map((id) =>
        formatPeerId(entry.machineId, id),
      ),
      archivedSessionIds: Array.from(entry.archivedSessionIds).map((id) =>
        formatPeerId(entry.machineId, id),
      ),
    };
  }

  private enforceEntryQuotas(entry: InternalMachineEntry): void {
    if (entry.sessions.size > this.maxSessionsPerMachine) {
      const sorted = Array.from(entry.sessions.entries()).sort(
        (a, b) =>
          extractSessionUpdatedAtMs(b[1]) - extractSessionUpdatedAtMs(a[1]) ||
          a[0].localeCompare(b[0]),
      );
      entry.sessions = new Map(sorted.slice(0, this.maxSessionsPerMachine));
      entry.truncated = true;
    }
    if (entry.bots.size > this.maxBotsPerMachine) {
      const kept = Array.from(entry.bots.entries()).slice(0, this.maxBotsPerMachine);
      entry.bots = new Map(kept);
      entry.truncated = true;
    }
    if (entry.workspaces.size > this.maxWorkspacesPerMachine) {
      const kept = Array.from(entry.workspaces.entries()).slice(0, this.maxWorkspacesPerMachine);
      entry.workspaces = new Map(kept);
      entry.truncated = true;
    }
    this.reconcileSessionReferences(entry);
  }

  private enforceByteBudget(entry: InternalMachineEntry): void {
    const estimateBytes = (): number =>
      Buffer.byteLength(
        JSON.stringify({
          workspaces: Array.from(entry.workspaces.values()),
          sessions: Array.from(entry.sessions.values()),
          bots: Array.from(entry.bots.values()),
          pinnedSessionIds: Array.from(entry.pinnedSessionIds),
          archivedSessionIds: Array.from(entry.archivedSessionIds),
        }),
        'utf8',
      );

    let bytes = estimateBytes();
    if (bytes <= this.maxCatalogPayloadBytes) return;
    entry.truncated = true;

    while (bytes > this.maxCatalogPayloadBytes && entry.sessions.size > 0) {
      const keys = Array.from(entry.sessions.keys());
      const dropCount = Math.max(1, Math.ceil(keys.length * 0.2));
      for (const k of keys.slice(Math.max(0, keys.length - dropCount))) {
        entry.sessions.delete(k);
      }
      bytes = estimateBytes();
    }
    while (bytes > this.maxCatalogPayloadBytes && entry.bots.size > 0) {
      const keys = Array.from(entry.bots.keys());
      const dropCount = Math.max(1, Math.ceil(keys.length * 0.25));
      for (const k of keys.slice(Math.max(0, keys.length - dropCount))) {
        entry.bots.delete(k);
      }
      bytes = estimateBytes();
    }
    while (bytes > this.maxCatalogPayloadBytes && entry.workspaces.size > 0) {
      const keys = Array.from(entry.workspaces.keys());
      const dropCount = Math.max(1, Math.ceil(keys.length * 0.25));
      for (const k of keys.slice(Math.max(0, keys.length - dropCount))) {
        entry.workspaces.delete(k);
      }
      bytes = estimateBytes();
    }
    this.reconcileSessionReferences(entry);
  }

  private reconcileSessionReferences(entry: InternalMachineEntry): void {
    for (const sid of Array.from(entry.pinnedSessionIds)) {
      if (!entry.sessions.has(sid)) entry.pinnedSessionIds.delete(sid);
    }
    for (const sid of Array.from(entry.archivedSessionIds)) {
      if (!entry.sessions.has(sid)) entry.archivedSessionIds.delete(sid);
    }
    for (const [wid, ws] of entry.workspaces.entries()) {
      if (!Array.isArray(ws.sessionIds)) continue;
      const filtered = ws.sessionIds.filter((prefixedSid) => {
        const localSid = extractRawLocalId(prefixedSid, entry.machineId);
        return Boolean(localSid && entry.sessions.has(localSid));
      });
      if (filtered.length !== ws.sessionIds.length) {
        entry.workspaces.set(wid, { ...ws, sessionIds: filtered });
      }
    }
  }

  syncCatalog(
    ctx: LiveShareCatalogContext,
    snapshot: ShareCatalogSnapshot,
    rawByteLength?: number,
  ): PeerDeviceLiveState {
    if (!isValidMachineId(snapshot.machineId)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Invalid machineId in share.catalog_sync: ${String(snapshot.machineId)}`,
      });
    }

    const now = this.now();
    const machineId = snapshot.machineId;
    const deviceId = cleanStr(ctx.deviceId || snapshot.deviceId);
    const hostName = cleanStr(snapshot.hostName) || deviceId || machineId;
    const platform = cleanStr(snapshot.platform) || 'unknown';
    const scratchCwd = cleanStr(snapshot.scratchCwd) || null;
    const key = makeMachineKey(ctx.ownerUserId, machineId);

    this.clearGraceTimer(key);

    // Clean up any stale deviceId -> key mapping if machine moved to a new deviceId
    const previous = this.entries.get(key);
    if (previous && previous.deviceId !== deviceId) {
      if (this.keyByDeviceId.get(previous.deviceId) === key) {
        this.keyByDeviceId.delete(previous.deviceId);
      }
    }

    const rawSessions = Array.isArray(snapshot.sessions) ? snapshot.sessions : [];
    const rawWorkspaces = Array.isArray(snapshot.workspaces) ? snapshot.workspaces : [];
    const rawBots = Array.isArray(snapshot.bots) ? snapshot.bots : [];

    let truncated = Boolean(snapshot.truncated);
    if (
      rawWorkspaces.length > this.maxWorkspacesPerMachine ||
      rawSessions.length > this.maxSessionsPerMachine ||
      rawBots.length > this.maxBotsPerMachine ||
      (rawByteLength !== undefined && rawByteLength > this.maxCatalogPayloadBytes)
    ) {
      truncated = true;
    }

    const sortedSessions = rawSessions
      .slice()
      .sort(
        (a, b) =>
          extractSessionUpdatedAtMs(b) - extractSessionUpdatedAtMs(a) ||
          cleanStr(a.sessionId ?? a.id).localeCompare(cleanStr(b.sessionId ?? b.id)),
      )
      .slice(0, this.maxSessionsPerMachine);

    const sessionsMap = new Map<string, PeerSessionSummary>();
    for (const s of sortedSessions) {
      const formatted = formatSessionEntry(s, {
        machineId,
        deviceId,
        hostName,
        platform,
        scratchCwd,
      });
      if (formatted) sessionsMap.set(formatted.localId, formatted.summary);
    }

    const allowedSessionIds = new Set(sessionsMap.keys());
    const workspacesMap = new Map<string, PeerWorkspaceSummary>();
    for (const w of rawWorkspaces.slice(0, this.maxWorkspacesPerMachine)) {
      const formatted = formatWorkspaceEntry(
        w,
        { machineId, deviceId, hostName, platform },
        allowedSessionIds,
      );
      if (formatted) workspacesMap.set(formatted.localId, formatted.summary);
    }

    const botsMap = new Map<string, PeerBotSummary>();
    for (const b of rawBots.slice(0, this.maxBotsPerMachine)) {
      const formatted = formatBotEntry(b, { machineId, deviceId, hostName, platform });
      if (formatted) botsMap.set(formatted.localId, formatted.summary);
    }

    const pinnedSessionIds = new Set<string>();
    for (const sid of snapshot.pinnedSessionIds ?? []) {
      const localSid = extractRawLocalId(sid, machineId);
      if (localSid && sessionsMap.has(localSid)) pinnedSessionIds.add(localSid);
    }

    const archivedSessionIds = new Set<string>();
    for (const sid of snapshot.archivedSessionIds ?? []) {
      const localSid = extractRawLocalId(sid, machineId);
      if (localSid && sessionsMap.has(localSid)) archivedSessionIds.add(localSid);
    }

    const entry: InternalMachineEntry = {
      ownerUserId: ctx.ownerUserId,
      spaceId: ctx.spaceId,
      deviceId,
      machineId,
      hostName,
      platform,
      scratchCwd,
      enabled: true,
      shareCapabilities:
        ctx.shareCapabilities && ctx.shareCapabilities.length > 0
          ? [...ctx.shareCapabilities]
          : [...DEFAULT_SHARE_CAPABILITIES],
      online: true,
      graceTimerActive: false,
      truncated,
      generatedAtMs:
        typeof snapshot.generatedAtMs === 'number' && Number.isFinite(snapshot.generatedAtMs)
          ? snapshot.generatedAtMs
          : now,
      updatedAtMs: now,
      workspaces: workspacesMap,
      sessions: sessionsMap,
      bots: botsMap,
      pinnedSessionIds,
      archivedSessionIds,
    };

    this.enforceByteBudget(entry);
    this.entries.set(key, entry);
    if (deviceId) {
      this.keyByDeviceId.set(deviceId, key);
    }

    const state = this.materializeState(entry);
    this.emitChange({
      kind: 'sync',
      ownerUserId: entry.ownerUserId,
      spaceId: entry.spaceId,
      machineId: entry.machineId,
      deviceId: entry.deviceId,
      workspacesUpsert: state.workspaces,
      sessionsUpsert: state.sessions,
      botsChanged: state.bots.length > 0,
      pinnedSessionIdsChanged:
        entry.pinnedSessionIds.size > 0 || (previous?.pinnedSessionIds.size ?? 0) > 0,
      archivedSessionIdsChanged:
        entry.archivedSessionIds.size > 0 || (previous?.archivedSessionIds.size ?? 0) > 0,
      tsMs: now,
    });
    return state;
  }

  applyCatalogDelta(
    ctx: LiveShareCatalogContext,
    delta: ShareCatalogDelta,
  ): PeerDeviceLiveState | null {
    if (!isValidMachineId(delta.machineId)) return null;
    const key = makeMachineKey(ctx.ownerUserId, delta.machineId);
    const entry = this.entries.get(key);
    if (!entry || entry.spaceId !== ctx.spaceId) return null;

    const now = this.now();
    if (cleanStr(delta.hostName)) entry.hostName = cleanStr(delta.hostName);
    if (cleanStr(delta.platform)) entry.platform = cleanStr(delta.platform);
    if (delta.scratchCwd !== undefined) {
      entry.scratchCwd = cleanStr(delta.scratchCwd) || null;
    }
    entry.updatedAtMs = typeof delta.tsMs === 'number' && Number.isFinite(delta.tsMs) ? delta.tsMs : now;

    const prevPinned = new Set(entry.pinnedSessionIds);
    const prevArchived = new Set(entry.archivedSessionIds);

    const meta = {
      machineId: entry.machineId,
      deviceId: entry.deviceId,
      hostName: entry.hostName,
      platform: entry.platform,
      scratchCwd: entry.scratchCwd,
    };

    const workspacesUpsertOut: PeerWorkspaceSummary[] = [];
    const workspacesRemoveOut: string[] = [];
    const sessionsUpsertOut: PeerSessionSummary[] = [];
    const sessionsRemoveOut: string[] = [];

    for (const rawId of (delta.workspacesRemove ?? []).slice(0, this.maxWorkspacesPerMachine)) {
      const localId = extractRawLocalId(rawId, entry.machineId);
      if (!localId) continue;
      entry.workspaces.delete(localId);
      workspacesRemoveOut.push(formatPeerId(entry.machineId, localId));
    }

    for (const rawId of (delta.sessionsRemove ?? []).slice(0, this.maxSessionsPerMachine)) {
      const localId = extractRawLocalId(rawId, entry.machineId);
      if (!localId) continue;
      entry.sessions.delete(localId);
      entry.pinnedSessionIds.delete(localId);
      entry.archivedSessionIds.delete(localId);
      sessionsRemoveOut.push(formatPeerId(entry.machineId, localId));
    }

    for (const rawId of (delta.botsRemove ?? []).slice(0, this.maxBotsPerMachine)) {
      const localId = extractRawLocalId(rawId, entry.machineId);
      if (!localId) continue;
      entry.bots.delete(localId);
    }

    for (const rawSession of (delta.sessionsUpsert ?? []).slice(0, this.maxSessionsPerMachine)) {
      const formatted = formatSessionEntry(rawSession, meta);
      if (!formatted) continue;
      const merged = mergePeerSessionUpdate(entry.sessions.get(formatted.localId), formatted.summary);
      entry.sessions.set(formatted.localId, merged);
      sessionsUpsertOut.push(merged);
    }

    const allowedLocalSessionIds = new Set(entry.sessions.keys());
    for (const rawWs of (delta.workspacesUpsert ?? []).slice(0, this.maxWorkspacesPerMachine)) {
      const formatted = formatWorkspaceEntry(rawWs, meta, allowedLocalSessionIds);
      if (!formatted) continue;
      entry.workspaces.set(formatted.localId, formatted.summary);
      workspacesUpsertOut.push(formatted.summary);
    }

    for (const rawBot of (delta.botsUpsert ?? []).slice(0, this.maxBotsPerMachine)) {
      const formatted = formatBotEntry(rawBot, meta);
      if (!formatted) continue;
      entry.bots.set(formatted.localId, formatted.summary);
    }

    if (Array.isArray(delta.pinnedSessionIds)) {
      entry.pinnedSessionIds.clear();
      for (const sid of delta.pinnedSessionIds) {
        const localSid = extractRawLocalId(sid, entry.machineId);
        if (localSid && entry.sessions.has(localSid)) entry.pinnedSessionIds.add(localSid);
      }
    }

    if (Array.isArray(delta.archivedSessionIds)) {
      entry.archivedSessionIds.clear();
      for (const sid of delta.archivedSessionIds) {
        const localSid = extractRawLocalId(sid, entry.machineId);
        if (localSid && entry.sessions.has(localSid)) entry.archivedSessionIds.add(localSid);
      }
    }

    this.enforceEntryQuotas(entry);
    this.enforceByteBudget(entry);

    const pinnedSessionIdsChanged =
      Array.isArray(delta.pinnedSessionIds) || !setsEqual(prevPinned, entry.pinnedSessionIds);
    const archivedSessionIdsChanged =
      Array.isArray(delta.archivedSessionIds) || !setsEqual(prevArchived, entry.archivedSessionIds);

    const botsChanged =
      Boolean(delta.botsChanged) ||
      Boolean(delta.botsUpsert && delta.botsUpsert.length > 0) ||
      Boolean(delta.botsRemove && delta.botsRemove.length > 0);

    this.emitChange({
      kind: 'delta',
      ownerUserId: entry.ownerUserId,
      spaceId: entry.spaceId,
      machineId: entry.machineId,
      deviceId: entry.deviceId,
      workspacesUpsert: workspacesUpsertOut,
      workspacesRemove: workspacesRemoveOut,
      sessionsUpsert: sessionsUpsertOut,
      sessionsRemove: sessionsRemoveOut,
      botsChanged,
      pinnedSessionIdsChanged,
      archivedSessionIdsChanged,
      tsMs: now,
    });

    return this.materializeState(entry);
  }

  applyEviction(
    ctx: LiveShareCatalogContext,
    eviction: ShareEvictPayload,
  ): {
    localWorkspaceIds: string[];
    localSessionIds: string[];
    localBotIds: string[];
    prefixedWorkspaceIds: string[];
    prefixedSessionIds: string[];
    prefixedBotIds: string[];
  } {
    const empty = {
      localWorkspaceIds: [],
      localSessionIds: [],
      localBotIds: [],
      prefixedWorkspaceIds: [],
      prefixedSessionIds: [],
      prefixedBotIds: [],
    };
    if (!isValidMachineId(eviction.machineId)) return empty;
    const key = makeMachineKey(ctx.ownerUserId, eviction.machineId);
    const entry = this.entries.get(key);
    if (!entry || entry.spaceId !== ctx.spaceId) return empty;

    const prevPinned = new Set(entry.pinnedSessionIds);
    const prevArchived = new Set(entry.archivedSessionIds);
    const localWorkspaceIds: string[] = [];
    const localSessionIds: string[] = [];
    const localBotIds: string[] = [];

    for (const rawId of eviction.workspaceIds ?? []) {
      const localId = extractRawLocalId(rawId, entry.machineId);
      if (!localId) continue;
      entry.workspaces.delete(localId);
      localWorkspaceIds.push(localId);
    }

    for (const rawId of eviction.sessionIds ?? []) {
      const localId = extractRawLocalId(rawId, entry.machineId);
      if (!localId) continue;
      entry.sessions.delete(localId);
      entry.pinnedSessionIds.delete(localId);
      entry.archivedSessionIds.delete(localId);
      localSessionIds.push(localId);
    }

    for (const rawId of eviction.botIds ?? []) {
      const localId = extractRawLocalId(rawId, entry.machineId);
      if (!localId) continue;
      entry.bots.delete(localId);
      localBotIds.push(localId);
    }

    if (localSessionIds.length > 0) {
      const evictedSet = new Set(localSessionIds);
      for (const [wid, ws] of entry.workspaces.entries()) {
        if (!Array.isArray(ws.sessionIds)) continue;
        const next = ws.sessionIds.filter((prefixedSid) => {
          const localSid = extractRawLocalId(prefixedSid, entry.machineId);
          return !localSid || !evictedSet.has(localSid);
        });
        if (next.length !== ws.sessionIds.length) {
          entry.workspaces.set(wid, { ...ws, sessionIds: next });
        }
      }
    }

    const now = this.now();
    entry.updatedAtMs = now;

    const prefixedWorkspaceIds = localWorkspaceIds.map((id) => formatPeerId(entry.machineId, id));
    const prefixedSessionIds = localSessionIds.map((id) => formatPeerId(entry.machineId, id));
    const prefixedBotIds = localBotIds.map((id) => formatPeerId(entry.machineId, id));

    if (
      prefixedWorkspaceIds.length > 0 ||
      prefixedSessionIds.length > 0 ||
      prefixedBotIds.length > 0
    ) {
      this.emitChange({
        kind: 'evict',
        ownerUserId: entry.ownerUserId,
        spaceId: entry.spaceId,
        machineId: entry.machineId,
        deviceId: entry.deviceId,
        workspacesRemove: prefixedWorkspaceIds,
        sessionsRemove: prefixedSessionIds,
        evictedWorkspaceIds: prefixedWorkspaceIds,
        evictedSessionIds: prefixedSessionIds,
        evictedBotIds: prefixedBotIds,
        botsChanged: prefixedBotIds.length > 0,
        pinnedSessionIdsChanged: !setsEqual(prevPinned, entry.pinnedSessionIds),
        archivedSessionIdsChanged: !setsEqual(prevArchived, entry.archivedSessionIds),
        tsMs: now,
      });
    }

    return {
      localWorkspaceIds,
      localSessionIds,
      localBotIds,
      prefixedWorkspaceIds,
      prefixedSessionIds,
      prefixedBotIds,
    };
  }

  private purgeKeyImmediately(key: string): PeerDeviceLiveState | null {
    this.clearGraceTimer(key);
    const entry = this.entries.get(key);
    if (!entry) return null;
    const snapshot = this.materializeState(entry);
    this.entries.delete(key);
    if (this.keyByDeviceId.get(entry.deviceId) === key) {
      this.keyByDeviceId.delete(entry.deviceId);
    }

    const now = this.now();
    const evictedWorkspaceIds = snapshot.workspaces.map((w) => w.workspaceId);
    const evictedSessionIds = snapshot.sessions.map((s) => s.sessionId);
    const evictedBotIds = snapshot.bots.map((b) => b.id);

    this.emitChange({
      kind: 'offline',
      ownerUserId: entry.ownerUserId,
      spaceId: entry.spaceId,
      machineId: entry.machineId,
      deviceId: entry.deviceId,
      workspacesRemove: evictedWorkspaceIds,
      sessionsRemove: evictedSessionIds,
      evictedWorkspaceIds,
      evictedSessionIds,
      evictedBotIds,
      botsChanged: evictedBotIds.length > 0,
      pinnedSessionIdsChanged: snapshot.pinnedSessionIds.length > 0,
      archivedSessionIdsChanged: snapshot.archivedSessionIds.length > 0,
      tsMs: now,
    });
    return snapshot;
  }

  /** 0ms immediate eviction by deviceId. */
  evictDevice(deviceId: string): PeerDeviceLiveState | null {
    const key = this.keyByDeviceId.get(deviceId);
    if (key) {
      return this.purgeKeyImmediately(key);
    }
    for (const [k, entry] of this.entries.entries()) {
      if (entry.deviceId === deviceId) {
        return this.purgeKeyImmediately(k);
      }
    }
    return null;
  }

  /** 0ms immediate eviction by (ownerUserId, machineId). */
  evictMachine(ownerUserId: string, machineId: string): PeerDeviceLiveState | null {
    const key = makeMachineKey(ownerUserId, machineId);
    return this.purgeKeyImmediately(key);
  }

  /** 0ms immediate eviction for graceful OS sleep / `device.going_offline`. */
  handleGoingOffline(ctx: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId?: string;
    reason?: string;
  }): PeerDeviceLiveState | null {
    if (ctx.machineId && isValidMachineId(ctx.machineId)) {
      const evicted = this.evictMachine(ctx.ownerUserId, ctx.machineId);
      if (evicted) return evicted;
    }
    return this.evictDevice(ctx.deviceId);
  }

  /**
   * Grace-window hold (`OFFLINE_GRACE_MS = 10_000`) for unexpected disconnects.
   * Keeps RAM catalog intact so short reconnects cause zero sidebar flicker.
   * Timer is always `.unref()`'d and cancelled by `cancelOfflineGrace` or `syncCatalog`.
   */
  handleUnexpectedDisconnect(ctx: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId?: string;
    graceMs?: number;
  }): void {
    let key: string | undefined;
    if (ctx.machineId && isValidMachineId(ctx.machineId)) {
      const candidate = makeMachineKey(ctx.ownerUserId, ctx.machineId);
      if (this.entries.has(candidate)) key = candidate;
    }
    if (!key) {
      key = this.keyByDeviceId.get(ctx.deviceId);
    }
    if (!key) return;

    const entry = this.entries.get(key);
    if (!entry) return;

    const graceMs =
      ctx.graceMs !== undefined && Number.isFinite(ctx.graceMs)
        ? Math.max(0, ctx.graceMs)
        : this.offlineGraceMs;

    if (graceMs <= 0) {
      const evicted = this.purgeKeyImmediately(key);
      if (evicted) {
        try {
          this.onGraceExpired?.({
            ownerUserId: evicted.ownerUserId,
            spaceId: evicted.spaceId,
            deviceId: evicted.deviceId,
            machineId: evicted.machineId,
            hostName: evicted.hostName,
          });
        } catch {
          // Isolate callback errors
        }
      }
      return;
    }

    entry.online = false;
    entry.graceTimerActive = true;
    entry.updatedAtMs = this.now();
    this.clearGraceTimer(key);

    const expectedDeviceId = entry.deviceId;
    const timer = setTimeout(() => {
      this.graceTimers.delete(key);
      const current = this.entries.get(key);
      if (!current || !current.graceTimerActive || current.deviceId !== expectedDeviceId) return;
      const evicted = this.purgeKeyImmediately(key);
      if (evicted) {
        try {
          this.onGraceExpired?.({
            ownerUserId: evicted.ownerUserId,
            spaceId: evicted.spaceId,
            deviceId: evicted.deviceId,
            machineId: evicted.machineId,
            hostName: evicted.hostName,
          });
        } catch {
          // Isolate callback errors
        }
      }
    }, graceMs);
    timer.unref?.();
    this.graceTimers.set(key, timer);
  }

  cancelOfflineGrace(ownerUserId: string, machineId: string): void {
    if (!isValidMachineId(machineId)) return;
    const key = makeMachineKey(ownerUserId, machineId);
    this.clearGraceTimer(key);
    const entry = this.entries.get(key);
    if (entry) {
      entry.graceTimerActive = false;
      entry.online = true;
      entry.updatedAtMs = this.now();
    }
  }

  getPeerState(ownerUserId: string, machineId: string): PeerDeviceLiveState | null {
    if (!isValidMachineId(machineId)) return null;
    const entry = this.entries.get(makeMachineKey(ownerUserId, machineId));
    return entry ? this.materializeState(entry) : null;
  }

  getPeerStateByDeviceId(deviceId: string): PeerDeviceLiveState | null {
    const key = this.keyByDeviceId.get(deviceId);
    if (!key) return null;
    const entry = this.entries.get(key);
    return entry ? this.materializeState(entry) : null;
  }

  listOnlinePeerStates(ownerUserId: string, spaceId: string): PeerDeviceLiveState[] {
    const out: PeerDeviceLiveState[] = [];
    for (const entry of this.entries.values()) {
      if (entry.ownerUserId !== ownerUserId || entry.spaceId !== spaceId) continue;
      if (!entry.enabled || !entry.online) continue;
      out.push(this.materializeState(entry));
    }
    return out;
  }

  listAggregatedWorkspaces(ownerUserId: string, spaceId: string): PeerWorkspaceSummary[] {
    const out: PeerWorkspaceSummary[] = [];
    for (const entry of this.entries.values()) {
      if (entry.ownerUserId !== ownerUserId || entry.spaceId !== spaceId) continue;
      if (!entry.enabled) continue;
      for (const ws of entry.workspaces.values()) {
        out.push(ws);
      }
    }
    return out;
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
    const sessions: PeerSessionSummary[] = [];
    const pinnedSessionIds: string[] = [];
    const archivedSessionIds: string[] = [];
    const remoteScratchCwdsSet = new Set<string>();

    for (const entry of this.entries.values()) {
      if (entry.ownerUserId !== ownerUserId || entry.spaceId !== spaceId) continue;
      if (!entry.enabled) continue;
      if (entry.scratchCwd) {
        remoteScratchCwdsSet.add(entry.scratchCwd);
      }
      for (const s of entry.sessions.values()) {
        sessions.push(s);
      }
      for (const sid of entry.pinnedSessionIds) {
        pinnedSessionIds.push(formatPeerId(entry.machineId, sid));
      }
      for (const sid of entry.archivedSessionIds) {
        archivedSessionIds.push(formatPeerId(entry.machineId, sid));
      }
    }

    sessions.sort(
      (a, b) =>
        extractSessionUpdatedAtMs(b) - extractSessionUpdatedAtMs(a) ||
        a.sessionId.localeCompare(b.sessionId),
    );
    return {
      sessions,
      pinnedSessionIds,
      archivedSessionIds,
      remoteScratchCwds: Array.from(remoteScratchCwdsSet),
    };
  }

  listAggregatedBots(ownerUserId: string, spaceId: string): PeerBotSummary[] {
    const out: PeerBotSummary[] = [];
    for (const entry of this.entries.values()) {
      if (entry.ownerUserId !== ownerUserId || entry.spaceId !== spaceId) continue;
      if (!entry.enabled) continue;
      for (const bot of entry.bots.values()) {
        out.push(bot);
      }
    }
    return out;
  }

  getStats(): {
    connectedMachines: number;
    totalWorkspaces: number;
    totalSessions: number;
    totalBots: number;
    graceTimersPending: number;
  } {
    let totalWorkspaces = 0;
    let totalSessions = 0;
    let totalBots = 0;
    for (const entry of this.entries.values()) {
      totalWorkspaces += entry.workspaces.size;
      totalSessions += entry.sessions.size;
      totalBots += entry.bots.size;
    }
    return {
      connectedMachines: this.entries.size,
      totalWorkspaces,
      totalSessions,
      totalBots,
      graceTimersPending: this.graceTimers.size,
    };
  }

  close(): void {
    for (const timer of this.graceTimers.values()) {
      clearTimeout(timer);
    }
    this.graceTimers.clear();
    this.entries.clear();
    this.keyByDeviceId.clear();
  }
}
