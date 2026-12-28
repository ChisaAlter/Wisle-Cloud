import { randomUUID } from 'node:crypto';
import { AppError } from '../../shared/errors.js';
import type { WisleCloudConfig } from '../../config.js';
import type { ExecutionContext } from '../identity/service.js';
import type { SpaceSessionService, SpaceSessionView } from './session-service.js';
import type { SpaceRuntimeService } from './sandbox-driver.js';
import { stoppedHome, volumeUnavailable } from './volume-reader.js';
import { SANDBOX_INTERNAL_TOKEN_HEADER, SANDBOX_SPACE_ID_HEADER } from './session-materializer.js';
import { stoppedDirectory } from './session-directory.js';

interface Dependencies {
  config?: WisleCloudConfig;
  runtimeService: SpaceRuntimeService;
  sessionService: SpaceSessionService;
  fetchImpl?: typeof fetch;
}

const runnerUrl = new URL('../../../docker/wisle-sandbox-plugin/runner-sessions.mjs', import.meta.url);

interface JournalReader {
  readStoppedSnapshot(home: string, sessionId: string): unknown;
  snapshotFromHistory(meta: SpaceSessionView, rows: unknown[]): unknown;
}

// This path cannot ensure/start an upstream. The directory is scoped by
// membership and the request is revalidated after any asynchronous I/O.
export async function browseStopped(
  deps: Dependencies, context: ExecutionContext, spaceId: string, sessionId?: string,
) {
  const { actorUserId, executionOwnerId } = context;
  const { runtimeService: runtime, sessionService: sessions } = deps;
  const descriptor = runtime.getRuntimeStatus(actorUserId, spaceId);
  const assertStopped = (current: typeof descriptor) => {
    if (current.executionOwnerId !== executionOwnerId || current.runnerId !== descriptor.runnerId ||
        current.spaceId !== spaceId || !['stopped', 'sleeping'].includes(current.state)) {
      throw volumeUnavailable();
    }
  };
  assertStopped(descriptor);
  const scope = { spaceId, tenantId: context.tenantId, wakeAvoided: true, billedMilliCredits: 0 };
  if (!sessionId) return { ...scope, ...stoppedDirectory(sessions, spaceId, context) };

  const requireVisible = () => {
    const view = sessions.getActiveSessionView(actorUserId, spaceId, sessionId);
    const acl = sessions.getSessionAclState(spaceId, sessionId);
    const native = !acl.exists && sessions.catalog.hasContent(spaceId, sessionId);
    if (acl.isManagedBot || acl.hidden || (!view && !native) ||
        sessions.isTransferFenced(spaceId, sessionId)) {
      throw new AppError({ code: 'VALIDATION_ERROR', status: 404, message: 'Session unavailable' });
    }
    return view;
  };
  const view = requireVisible();
  async function readJournal() {
    if (view && !view.activeHostKind && !view.targetInstanceId) {
      const reader = await import(runnerUrl.href) as JournalReader;
      return reader.snapshotFromHistory(view, sessions.getHistory(actorUserId, spaceId, view.sessionId));
    }
    if (descriptor.executionMode === 'self_hosted_process' && deps.config) {
      const reader = await import(runnerUrl.href) as JournalReader;
      return reader.readStoppedSnapshot(stoppedHome(deps.config.runnerWorkspaceRoot, spaceId), sessionId!);
    }
    if (descriptor.executionMode !== 'cloud_sandbox') throw volumeUnavailable();
    const operationId = randomUUID();
    return runtime.withStoppedVolume(actorUserId, { action: 'preview', spaceId, sessionId: sessionId!, operationId },
      async ({ upstreamBaseUrl, internalToken }) => {
        const res = await (deps.fetchImpl ?? fetch)(upstreamBaseUrl + '/_wisle/sessions/preview', {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15_000),
          headers: {
            'content-type': 'application/json', [SANDBOX_SPACE_ID_HEADER]: spaceId,
            [SANDBOX_INTERNAL_TOKEN_HEADER]: internalToken,
          },
          body: JSON.stringify({ operationId, sessionId }),
        });
        if (!res.ok) throw volumeUnavailable();
        return res.json();
      });
  }
  const frame = await readJournal() as { type?: string; header?: { id?: string }; records?: unknown[] };
  assertStopped(runtime.getRuntimeStatus(actorUserId, spaceId));
  const current = requireVisible();
  if (current?.leaseEpoch !== view?.leaseEpoch || frame?.type !== 'snapshot' ||
      frame.header?.id !== sessionId || !Array.isArray(frame.records)) throw volumeUnavailable();
  return { ...scope, frame };
}
