// Shared projection of native sessions, persisted placement, and visible
// workspace membership for desktop, offline reads and the mobile gateway.
import type { ExecutionContext, IdentityService } from '../identity/service.js';
import { isManagedBotOwnerTag } from '../switches/contract.js';
import type { CatalogRead } from './session-catalog.js';
import { resolveCloudExecutionTarget, type CloudTargetMetadata } from './session-materializer.js';
import type { SpaceSessionService, SpaceSessionView, SpaceWorkspaceCacheView } from './session-service.js';

export const SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX = 'ws_space_';

export function attachTargetMeta<T extends Record<string, unknown>>(
  rec: T,
  targetMeta: CloudTargetMetadata,
): T {
  const out: Record<string, unknown> = { ...rec };
  if (typeof out.targetMode !== 'string' || !out.targetMode) {
    out.targetMode = targetMeta.targetMode;
  }
  if (!out.executionTarget || typeof out.executionTarget !== 'object') {
    out.executionTarget = targetMeta.executionTarget;
  }
  if (
    targetMeta.targetDeviceId &&
    (typeof out.targetDeviceId !== 'string' || !out.targetDeviceId)
  ) {
    out.targetDeviceId = targetMeta.targetDeviceId;
  }
  return out as T;
}

interface CloudWorkspaceMeta {
  spaceId: string;
  title: string;
  createdAtMs: number;
  updatedAtMs?: number;
}

export function buildCloudWorkspaceMeta(
  spaceId: string,
  execCtx: ExecutionContext,
  identityService?: IdentityService,
): CloudWorkspaceMeta {
  let title = execCtx.space?.name?.trim() || '';
  let createdAtMs = execCtx.space?.createdAtMs;
  const updatedAtMs = execCtx.space?.updatedAtMs;
  if ((!title || !createdAtMs) && identityService) {
    const match = identityService
      .listUserSpaces(execCtx.actorUserId)
      .find((space) => space.id === spaceId);
    if (match) {
      title ||= match.name?.trim() || '';
      createdAtMs ||= match.createdAtMs;
    }
  }
  return {
    spaceId,
    title: title || 'Wisle Cloud',
    createdAtMs: createdAtMs || Date.now(),
    updatedAtMs,
  };
}

export function isUpstreamRecordManagedBot(
  rec: Record<string, unknown>,
  managedBotIds?: ReadonlySet<string>,
): boolean {
  const sid = typeof rec.sessionId === 'string' ? rec.sessionId : '';
  if (sid && managedBotIds?.has(sid)) return true;
  if (typeof rec.botId === 'string' && rec.botId.trim()) return true;
  if (typeof rec.ownerTag === 'string' && isManagedBotOwnerTag(rec.ownerTag)) return true;
  if (typeof rec.owner === 'string' && isManagedBotOwnerTag(rec.owner)) return true;
  const pres =
    rec.presentation && typeof rec.presentation === 'object' && !Array.isArray(rec.presentation)
      ? (rec.presentation as Record<string, unknown>)
      : null;
  if (typeof pres?.owner === 'string' && isManagedBotOwnerTag(pres.owner)) return true;
  const proj =
    rec.projections && typeof rec.projections === 'object' && !Array.isArray(rec.projections)
      ? (rec.projections as Record<string, unknown>)
      : null;
  const vals =
    proj?.values && typeof proj.values === 'object' && !Array.isArray(proj.values)
      ? (proj.values as Record<string, unknown>)
      : null;
  if (typeof vals?.owner === 'string' && isManagedBotOwnerTag(vals.owner)) return true;
  const valPres =
    vals?.presentation && typeof vals.presentation === 'object' && !Array.isArray(vals.presentation)
      ? (vals.presentation as Record<string, unknown>)
      : null;
  if (typeof valPres?.owner === 'string' && isManagedBotOwnerTag(valPres.owner)) return true;
  return false;
}

export function rememberDirectory(
  service: SpaceSessionService, spaceId: string, rows: unknown[], blocked: ReadonlySet<string>,
  read?: CatalogRead, complete = false,
) {
  const entries = rows.flatMap(raw => {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return [];
    const item = raw as Record<string, unknown>;
    const sessionId = item.sessionId;
    if (typeof sessionId !== 'string' || !sessionId || sessionId.startsWith('peer~') ||
      blocked.has(sessionId) || isUpstreamRecordManagedBot(item) || item.shareSource === 'live-peer' ||
      (item.spaceId && item.spaceId !== spaceId) || (item.visibilityState && item.visibilityState !== 'active')) return [];
    const values = (item.projections as { values?: Record<string, unknown> } | undefined)?.values;
    const title = values?.title ?? item.title;
    const blank = item.blank ?? (values?.sessionListMetadata as { blank?: boolean } | undefined)?.blank;
    return [{
      sessionId, title: typeof title === 'string' ? title : '',
      cwd: typeof item.cwd === 'string' && item.cwd ? item.cwd : null,
      workspaceId: typeof item.workspaceId === 'string' ? item.workspaceId : null,
      updatedAtMs: Number.isSafeInteger(item.updatedAt) ? Number(item.updatedAt) : Date.now(),
      blank: blank === true, isScratch: item.isScratch === true ||
        (typeof item.scratchCwd === 'string' && item.scratchCwd === item.cwd),
    }];
  });
  service.catalog.remember(spaceId, entries, read, complete);
}

export function readSessionDirectory(
  service: SpaceSessionService, actorUserId: string, spaceId: string, includeManagedBots = false,
) {
  const dbSessions = service.listSessions(actorUserId, spaceId, { includeManagedBots });
  const hiddenIds = service.getHiddenSessionIds(spaceId);
  const managedBotIds = service.getManagedBotSessionIds(spaceId);
  const blockedIds = includeManagedBots ? hiddenIds : new Set([...hiddenIds, ...managedBotIds]);
  return { dbSessions, hiddenIds, managedBotIds, blockedIds };
}

// Serve the last visible directory without asking ensureUpstreamForSpace
// to auto-start a sleeping runtime. No cached entry can override a tombstone.
export function stoppedDirectory(service: SpaceSessionService, spaceId: string, context: ExecutionContext) {
  const { dbSessions, blockedIds: blocked, managedBotIds: managed } =
    readSessionDirectory(service, context.actorUserId, spaceId);
  const layout = service.sidebarState(spaceId);
  const native = service.catalog.list(spaceId).filter(row => !row.blank).map(row => ({
    sessionId: row.sessionId, updatedAt: row.updatedAtMs, agentAvailable: true,
    formatStatus: 'current', running: false, blank: false,
    isScratch: row.isScratch || !!row.cwd && row.cwd === layout.scratchCwd,
    ...(row.workspaceId ? { workspaceId: row.workspaceId } : {}),
    projections: { kind: 'sequenced', asOfSeq: 0, values: {
      title: row.title, sessionListMetadata: { blank: false },
    } },
  }));
  const sessions = mergeSessionSummaryLists(native, dbSessions, resolveCloudExecutionTarget(), blocked, { managedBotIds: managed });
  const visible = new Set(sessions.map(row => (row as { sessionId: string }).sessionId));
  const cachedWorkspaces = service.listSpaceWorkspaces(spaceId);
  for (const workspace of cachedWorkspaces) {
    for (const id of workspace.sessionIds) if (!visible.has(id)) blocked.add(id);
  }
  const workspace = mergeCloudWorkspaceState({
    meta: buildCloudWorkspaceMeta(spaceId, context), rawItems: [], cachedWorkspaces,
    hiddenSessionIds: blocked, dbSessions,
    rawArchivedIds: layout.archivedSessionIds.filter(id => visible.has(id)),
  });
  return { sessions, workspace: {
    ...workspace, pinnedSessionIds: layout.pinnedSessionIds.filter(id => visible.has(id)),
  } };
}

export function toHarnessSessionSummary(view: SpaceSessionView, targetMeta: CloudTargetMetadata) {
  const blank = view.projections?.values?.sessionListMetadata?.blank ?? false;
  const title = view.projections?.values?.title ?? view.title;
  const presentation =
    view.presentation && view.presentation.owner
      ? view.presentation
      : view.ownerTag
        ? { owner: view.ownerTag, title }
        : undefined;
  const placementEpoch = view.placementEpoch ?? view.leaseEpoch ?? 1;
  const rootDigest = view.rootDigest ?? view.currentRootDigest ?? null;
  return {
    sessionId: view.sessionId,
    updatedAt: view.updatedAtMs,
    agentAvailable: true,
    formatStatus: 'current' as const,
    running: view.running,
    blank,
    targetMode: view.targetMode ?? targetMeta.targetMode,
    executionTarget: view.executionTarget ?? targetMeta.executionTarget,
    ...(view.targetDeviceId || targetMeta.targetDeviceId
      ? { targetDeviceId: view.targetDeviceId ?? targetMeta.targetDeviceId }
      : {}),
    ...(view.isScratch && !view.workspaceId ? { isScratch: true } : {}),
    ...(view.workspaceId && !view.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)
      ? { workspaceId: view.workspaceId }
      : {}),
    ...(view.ownerTag ? { ownerTag: view.ownerTag } : {}),
    ...(view.botId ? { botId: view.botId } : {}),
    placementEpoch,
    ...(rootDigest ? { rootDigest } : {}),
    ...(presentation ? { presentation } : {}),
    projections: {
      kind: 'sequenced' as const,
      asOfSeq: 0,
      values: {
        title,
        sessionListMetadata: { blank },
        ...(presentation ? { presentation } : {}),
      },
    },
  };
}

export function isSyntheticCloudWorkspace(rec: Record<string, unknown>, spaceId?: string): boolean {
  const wsId = typeof rec.workspaceId === 'string' ? rec.workspaceId.trim() : '';
  if (wsId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)) return true;
  if (spaceId && typeof rec.path === 'string' && rec.path.trim() === `/wisle/spaces/${spaceId}`) {
    return true;
  }
  return false;
}

function cachedWorkspaceToView(cw: SpaceWorkspaceCacheView): Record<string, unknown> {
  return {
    workspaceId: cw.workspaceId,
    title: cw.title,
    path: cw.path,
    ...(cw.gitRemoteKey ? { gitRemoteKey: cw.gitRemoteKey } : {}),
    shareSource: 'cloud-sandbox',
    sessionIds: cw.sessionIds,
    createdAt: new Date(cw.createdAtMs).toISOString(),
    updatedAt: new Date(cw.updatedAtMs).toISOString(),
  };
}

// Filter before publishing both live and cached views. A deliberately empty
// workspace is different from a project whose entire membership has moved.
export function visibleWorkspace(
  source: Record<string, unknown>, spaceId: string, hidden?: ReadonlySet<string>,
): Record<string, unknown> | null {
  const workspaceId = typeof source.workspaceId === 'string' ? source.workspaceId.trim() : '';
  if (!workspaceId || isSyntheticCloudWorkspace(source, spaceId)) return null;
  const members = Array.isArray(source.sessionIds)
    ? source.sessionIds.filter((id): id is string => typeof id === 'string' && !!id) : [];
  const sessionIds = [...new Set(members.filter(id => !hidden?.has(id)))];
  if (members.length && !sessionIds.length) return null;
  return { ...source, workspaceId, sessionIds, shareSource: source.shareSource || 'cloud-sandbox' };
}

export function mergeCloudWorkspaceState(params: {
  meta: CloudWorkspaceMeta;
  rawItems: unknown[];
  cachedWorkspaces?: SpaceWorkspaceCacheView[];
  rawArchivedIds?: unknown[];
  dbSessions: SpaceSessionView[];
  hiddenSessionIds?: ReadonlySet<string>;
}): {
  items: Record<string, unknown>[];
  archivedSessionIds: string[];
} {
  const {
    meta,
    rawItems,
    cachedWorkspaces = [],
    rawArchivedIds = [],
    dbSessions,
    hiddenSessionIds,
  } = params;

  const realWorkspaces: Record<string, unknown>[] = [];
  const workspacesById = new Map<string, Record<string, unknown>>();

  const known = new Set<string>();
  for (const item of [...rawItems, ...cachedWorkspaces.map(cachedWorkspaceToView)]) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const raw = item as Record<string, unknown>;
    const wsId = typeof raw.workspaceId === 'string' ? raw.workspaceId.trim() : '';
    if (!wsId || known.has(wsId) || wsId.startsWith('peer~')) continue;
    known.add(wsId);
    const rec = visibleWorkspace(raw, meta.spaceId, hiddenSessionIds);
    if (!rec) continue;
    realWorkspaces.push(rec);
    workspacesById.set(wsId, rec);
  }

  const sortedDb = [...dbSessions].sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  for (const dbView of sortedDb) {
    if (hiddenSessionIds?.has(dbView.sessionId)) continue;
    if (!dbView.workspaceId || dbView.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)) {
      continue;
    }
    const targetWs = workspacesById.get(dbView.workspaceId);
    if (!targetWs) continue;
    const existingIds = targetWs.sessionIds as string[];
    if (!existingIds.includes(dbView.sessionId)) {
      existingIds.push(dbView.sessionId);
    }
  }

  const archivedSessionIds: string[] = [];
  const seenArchived = new Set<string>();
  for (const sid of rawArchivedIds) {
    if (
      typeof sid === 'string' &&
      sid &&
      !hiddenSessionIds?.has(sid) &&
      !seenArchived.has(sid)
    ) {
      seenArchived.add(sid);
      archivedSessionIds.push(sid);
    }
  }
  for (const dbView of sortedDb) {
    if (
      dbView.archived &&
      !hiddenSessionIds?.has(dbView.sessionId) &&
      !seenArchived.has(dbView.sessionId)
    ) {
      seenArchived.add(dbView.sessionId);
      archivedSessionIds.push(dbView.sessionId);
    }
  }

  return {
    items: realWorkspaces,
    archivedSessionIds,
  };
}

export function mergeSessionSummaryLists(
  upstreamItems: unknown[],
  dbSessions: SpaceSessionView[],
  targetMeta: CloudTargetMetadata,
  hiddenSessionIds?: ReadonlySet<string>,
  options: { includeManagedBots?: boolean; managedBotIds?: ReadonlySet<string> } = {},
): unknown[] {
  const byId = new Map<string, Record<string, unknown>>();
  const extras: unknown[] = [];

  for (const item of upstreamItems) {
    if (item && typeof item === 'object' && !Array.isArray(item)) {
      const rec = attachTargetMeta(item as Record<string, unknown>, targetMeta);
      if (typeof rec.sessionId === 'string' && rec.sessionId.length > 0) {
        if (hiddenSessionIds?.has(rec.sessionId)) {
          continue;
        }
        if (
          !options.includeManagedBots &&
          isUpstreamRecordManagedBot(rec, options.managedBotIds)
        ) {
          continue;
        }
        byId.set(rec.sessionId, rec);
        continue;
      }
    }
    extras.push(item);
  }

  for (const dbView of dbSessions) {
    if (hiddenSessionIds?.has(dbView.sessionId)) continue;
    const summary = toHarnessSessionSummary(dbView, targetMeta);
    const existing = byId.get(dbView.sessionId);
    if (!existing) {
      byId.set(dbView.sessionId, summary);
    } else {
      // Enrich upstream item with authoritative control-plane ownership & placement metadata.
      if (summary.workspaceId && !existing.workspaceId) existing.workspaceId = summary.workspaceId;
      if (summary.isScratch && !existing.workspaceId) existing.isScratch = true;
      if (dbView.ownerTag && !existing.ownerTag) existing.ownerTag = dbView.ownerTag;
      if (dbView.botId && !existing.botId) existing.botId = dbView.botId;
      if (dbView.placementEpoch && !existing.placementEpoch) {
        existing.placementEpoch = dbView.placementEpoch;
      }
      if (dbView.rootDigest && !existing.rootDigest) existing.rootDigest = dbView.rootDigest;
      if (dbView.ownerTag && dbView.presentation?.owner && !existing.presentation) {
        existing.presentation = dbView.presentation;
      }
    }
  }

  const merged = Array.from(byId.values()).sort(
    (a, b) => Number(b.updatedAt ?? 0) - Number(a.updatedAt ?? 0),
  );
  return extras.length > 0 ? [...merged, ...extras] : merged;
}
