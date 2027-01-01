import { AppError } from '../../shared/errors.js';
import type { ExecutionContext } from '../identity/service.js';
import {
  buildCloudWorkspaceMeta,
  isUpstreamRecordManagedBot,
  mergeCloudWorkspaceState,
  mergeSessionSummaryLists,
  readSessionDirectory,
  rememberDirectory,
} from '../runtime/session-directory.js';
import type { SpaceSessionService } from '../runtime/session-service.js';
import { resolveCloudExecutionTarget } from '../runtime/session-materializer.js';
import type { SandboxInstanceDescriptor } from '../runtime/sandbox-driver.js';

type Row = Record<string, unknown>;
const isRow = (item: unknown): item is Row => !!item && typeof item === 'object' && !Array.isArray(item);

// Legacy mobile clients send a flat request. The current transport also
// accepts named arguments and nested session addresses.
export function checkMobilePlacement(
  service: SpaceSessionService, spaceId: string, method: string, payload: unknown,
): void {
  if (!/^(session|workspace|subagent)\./.test(method) || !isRow(payload)) return;
  const ids = new Set<string>();
  const args = isRow(payload.args) ? payload.args : payload;
  for (const item of [payload, args, args.request, args._request]) {
    if (!isRow(item)) continue;
    for (const id of [item.sessionId, item.childSessionId, isRow(item.address) && item.address.sessionId]) {
      if (typeof id === 'string' && id.trim()) ids.add(id.trim());
    }
  }
  for (const id of ids) {
    const acl = service.getSessionAclState(spaceId, id);
    if (acl.hidden || acl.isManagedBot) {
      throw new AppError({ code: 'SESSION_NOT_FOUND', status: 404, message: 'Session unavailable' });
    }
    if (service.isTransferFenced(spaceId, id)) {
      throw new AppError({ code: 'SWITCH_INVALID_STATE', status: 409, message: 'Session is being transferred' });
    }
  }
}

export function mobileDirectoryResult(
  service: SpaceSessionService, context: ExecutionContext, runtime: SandboxInstanceDescriptor,
  method: string, result: unknown,
): unknown {
  if (method !== 'session.list' && method !== 'session.search' && method !== 'workspace.list') return result;
  const row = Array.isArray(result) ? { items: result } : result;
  if (!isRow(row) || !Array.isArray(row.items)) return result;
  const { actorUserId, spaceId } = context;
  const { dbSessions, blockedIds, managedBotIds } = readSessionDirectory(service, actorUserId, spaceId);
  if (method === 'workspace.list') {
    const layout = service.sidebarState(spaceId);
    const visible = mergeCloudWorkspaceState({
      meta: buildCloudWorkspaceMeta(spaceId, context),
      dbSessions, hiddenSessionIds: blockedIds, rawItems: row.items,
      cachedWorkspaces: service.listSpaceWorkspaces(spaceId),
      rawArchivedIds: Array.isArray(row.archivedSessionIds) ? row.archivedSessionIds : layout.archivedSessionIds,
    });
    const pinned = Array.isArray(row.pinnedSessionIds) ? row.pinnedSessionIds : layout.pinnedSessionIds;
    return { ...row, ...visible, pinnedSessionIds: pinned.filter(id => typeof id === 'string' && !blockedIds.has(id)) };
  }
  if (method === 'session.search') {
    return { ...row, items: row.items.filter(item => isRow(item) && typeof item.sessionId === 'string'
      && !blockedIds.has(item.sessionId) && !isUpstreamRecordManagedBot(item, managedBotIds)) };
  }
  const items = mergeSessionSummaryLists(row.items, dbSessions, resolveCloudExecutionTarget(runtime),
    blockedIds, { managedBotIds });
  return { ...row, items };
}


// Keep protocol-specific stream envelopes and raw baselines on the server.
// A client gets only changes it can use in its current directory.
export function mobileUpdates(service: SpaceSessionService, spaceId: string) {
  let previousDirectAdd: unknown;
  const visible = (item: Row) => {
    if (item.spaceId && item.spaceId !== spaceId) return false;
    if (isUpstreamRecordManagedBot(item)) return false;
    if (typeof item.sessionId !== 'string') return true;
    const acl = service.getSessionAclState(spaceId, item.sessionId);
    return !acl.isManagedBot && (!acl.hidden || item.type === 'host/session-removed');
  };
  function workspace(update: Row): Row[] {
    if ((update.type === 'baseline' || update.type === 'replace') && isRow(update.value)) {
      const state = update.value;
      if (Array.isArray(state.items)) service.upsertSpaceWorkspaces(spaceId, state.items.filter(isRow));
      service.rememberSidebar(spaceId, state);
      return update.type === 'baseline' ? [] : [{ type: 'host/workspace-changed' }];
    }
    if (update.type === 'upsert' && isRow(update.workspace)) {
      service.upsertSpaceWorkspaces(spaceId, [update.workspace]);
      return [{ type: 'host/workspace-changed', workspaceId: update.workspace.workspaceId }];
    }
    if (update.type === 'remove' && typeof update.workspaceId === 'string') {
      service.deleteSpaceWorkspace(spaceId, update.workspaceId);
      return [{ type: 'host/workspace-removed', workspaceId: update.workspaceId }];
    }
    if (Array.isArray(update.archivedSessionIds) || Array.isArray(update.pinnedSessionIds)) {
      service.rememberSidebar(spaceId, update);
      return [{ type: 'host/archived-sessions-changed' }];
    }
    return [{ type: 'host/workspace-order-changed' }];
  }

  return (payload: Row): Row[] => {
    // The self-hosted runner emits both a legacy notification and its native
    // equivalent. One session creation must cause just one mobile update.
    const direct = previousDirectAdd;
    previousDirectAdd = undefined;
    if (payload.type !== 'item') {
      if (!visible(payload)) return [];
      if (payload.type === 'host/session-added') previousDirectAdd = payload.sessionId;
      return [payload];
    }
    const value = payload.value;
    if (!isRow(value)) return [];
    if (payload.streamId === 'mob_workspace') return workspace(value);
    if (payload.streamId === 'mob_control') {
      if (value.type !== 'projection' || !visible(value) || !Array.isArray(value.changes)) return [];
      return value.changes.filter(isRow).flatMap(change =>
        typeof change.key === 'string' && ['title', 'sessionListMetadata', 'presentation'].includes(change.key)
          ? [{ type: 'session/projection', sessionId: value.sessionId, seq: value.seq,
            key: change.key, value: change.val }] : []);
    }
    if (payload.streamId !== 'mob_events' || value.type !== 'emit' || !Array.isArray(value.args)) return [];
    const first = value.args[0];
    if (value.event === 'api-session/added' && isRow(first) && typeof first.sessionId === 'string' && visible(first)) {
      rememberDirectory(service, spaceId, [first], new Set());
      if (first.sessionId === direct) return [];
      return [{ ...first, type: 'host/session-added' }];
    }
    if ((value.event === 'api-session/removed' || value.event === 'api-session/deleted') && typeof first === 'string') {
      service.catalog.removed(spaceId, [first]);
      const removed = { type: 'host/session-removed', sessionId: first };
      return visible(removed) ? [removed] : [];
    }
    return [];
  };
}
