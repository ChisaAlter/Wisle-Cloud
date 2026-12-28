// A short-lived, single-operation reader on a sleeping volume.
// No Harness, tools, model provider or normal data plane is started here.
import { readStoppedSnapshot } from './runner-sessions.mjs';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import {
  discardTransfer, exportBotTransfer, handleExportActiveSession, readNodeRequestJson, verifySandboxInternalAuth,
} from './index.mjs';

function respond(res, status, value) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', connection: 'close' });
  res.end(JSON.stringify(value));
}

export function createVolumeReader({ dshHome, spaceId, operationId, sessionId, botId, internalToken, jobId, action }) {
  if (!dshHome || !spaceId || !operationId || !internalToken || !jobId ||
      (action !== 'discard' && !sessionId) || !['export', 'discard', 'preview'].includes(action)) {
    throw new Error('Missing transfer scope');
  }
  return createServer({ requestTimeout: 10_000, headersTimeout: 5_000 }, async (req, res) => {
    if (req.method === 'GET' && req.url === '/_wisle/volume-health') return respond(res, 200, { jobId });
    const auth = verifySandboxInternalAuth(req, { internalToken, spaceId });
    if (!auth.ok) return respond(res, auth.status, { ok: false, code: auth.code });
    if (req.method !== 'POST') return respond(res, 405, { ok: false });
    try {
      const body = await readNodeRequestJson(req, 16 * 1024);
      if (action === 'preview' && req.url === '/_wisle/sessions/preview' &&
          body.sessionId === sessionId && body.operationId === operationId) {
        return respond(res, 200, readStoppedSnapshot(dshHome, sessionId));
      }
      if (action === 'export' && req.url === '/_wisle/sessions/export-active' &&
          body.sessionId === sessionId && body.freezeOperationId === operationId && body.upToSeq == null &&
          Boolean(body.includeWorkspace) === !botId) {
        return respond(res, 200, await handleExportActiveSession({ dshHome, body }));
      }
      if (action === 'export' && req.url === '/_wisle/bots/state-export' &&
          botId && body.botId === botId && body.operationId === operationId && body.portable === true) {
        return respond(res, 200, await exportBotTransfer({ dshHome, body }));
      }
      if (action === 'discard' && req.url === '/_wisle/sessions/discard' &&
          body.operationId === operationId && body.expectedFreezeOperationId === operationId &&
          (body.unfreezeSessionId || '') === (sessionId || '')) {
        return respond(res, 200, await discardTransfer({ dshHome, body }));
      }
      return respond(res, 403, { ok: false, code: 'TRANSFER_SCOPE_MISMATCH' });
    } catch (error) {
      return respond(res, error.status ?? 500, { ok: false, code: error.code ?? 'TRANSFER_FAILED' });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const server = createVolumeReader({
    dshHome: env.DSH_HOME, spaceId: env.WISLE_SPACE_ID, internalToken: env.WISLE_SANDBOX_INTERNAL_TOKEN,
    sessionId: env.WISLE_TRANSFER_SESSION, botId: env.WISLE_TRANSFER_BOT,
    operationId: env.WISLE_TRANSFER_ID, jobId: env.WISLE_VOLUME_JOB, action: env.WISLE_VOLUME_ACTION,
  });
  server.listen(Number(env.PORT), '0.0.0.0');
  // The driver normally removes this process in finally. Bound its lifetime
  // independently so a control-plane crash cannot leave a new service running.
  setTimeout(() => process.exit(1), 90_000).unref();
}
