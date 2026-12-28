import { once } from 'node:events';
import { createServer, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, it, vi } from 'vitest';
import { apiJson, withTempCloudServer } from './helpers.js';

function entry(sessionId: string, blank = false) {
  return { sessionId, title: sessionId, blank, updatedAt: 1 };
}

it('persists only confirmed session changes and orders concurrent directory reads per space', async () => {
  await withTempCloudServer({ config: { serverMode: 'self-hosted' } }, async ({ server }) => {
    const { baseUrl, ctx } = server;
    const account = await apiJson(baseUrl, '/api/v1/auth/register', {
      method: 'POST', body: { username: 'directory', email: 'directory@example.com', password: 'Password123!' },
    });
    const { accessToken: token, defaultSpace: { id: spaceId } } = account.json.data;
    const upstream = createServer();
    upstream.listen(0, '127.0.0.1');
    await once(upstream, 'listening');
    const origin = 'http://127.0.0.1:' + (upstream.address() as AddressInfo).port;
    const service = ctx.services.runtime;
    const route = vi.spyOn(service, 'ensureUpstreamForSpace').mockImplementation(async (actor, space) => ({
      ...service.getRuntimeStatus(actor, space), state: 'running', upstreamBaseUrl: origin,
    }));
    const root = '/spaces/' + spaceId + '/api/';
    let serial = 0;
    async function start(method: string, request: Record<string, unknown> = {}) {
      const rpcId = 'request-' + ++serial;
      const received = once(upstream, 'request');
      const response = apiJson(baseUrl, root + method, {
        token, method: 'POST',
        body: { type: 'client-request', rpcId, payload: { args: { request } } },
      });
      const [, res] = await Promise.race([received, response.then(early => {
        throw new Error('Unexpected proxy response before ' + method + ' reached upstream (' + early.status + ')');
      })]) as [unknown, ServerResponse];
      return async (value: unknown, ok = true) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ type: 'server-response', rpcId, result: ok ? { ok, value } : { ok, error: value } }));
        const replied = await response;
        expect(replied.status).toBe(200);
        expect(replied.json).toMatchObject({ type: 'server-response', rpcId, result: { ok } });
      };
    }
    async function offline() {
      const reply = await apiJson(baseUrl, '/api/v1/spaces/' + spaceId + '/runtime/offline', { token });
      expect(reply.status).toBe(200);
      return reply.json.data;
    }
    const ids = async () => (await offline()).sessions.map((row: { sessionId: string }) => row.sessionId).sort();
    try {
      const items = [{ ...entry('blank', true), cwd: '/scratch' }, entry('parent'), entry('child'), entry('keep')];
      await (await start('session/list'))({ items });
      await (await start('workspace/list'))({ scratchCwd: '/scratch', items: [
        { workspaceId: 'project', path: '/repo', sessionIds: ['blank', 'parent', 'child', 'keep'] },
      ] });
      await (await start('session/prompt', { sessionId: 'blank' }))({ accepted: false });
      await (await start('session/delete', { sessionId: 'keep' }))({ code: 'NOT_ARCHIVED' }, false);
      await (await start('session/list', { cursor: 'page-two' }))({ items: [] });
      expect(await ids()).toEqual(['child', 'keep', 'parent']);
      const stale = await start('session/list');
      await (await start('session/ensureBlank'))({ session: entry('created', true) });
      for (const sessionId of ['blank', 'created']) {
        await (await start('session/prompt', { sessionId }))({ accepted: true });
      }
      await (await start('session/delete', { sessionId: 'parent' }))({
        deletedSessionIds: ['parent', 'child'], archivedSessionIds: ['keep'],
      });
      await stale({ items });
      expect(await ids()).toEqual(['blank', 'created', 'keep']);
      await (await start('workspace/pinSession', { sessionId: 'created' }))({
        pinnedSessionIds: ['created', 'blank', 'child', 'created', 'peer~unavailable'],
      });
      const paused = await offline();
      expect(paused.workspace.items[0].sessionIds).toEqual(['blank', 'keep']);
      expect(paused.workspace.archivedSessionIds).toEqual(['keep']);
      expect(paused.workspace.pinnedSessionIds).toEqual(['created', 'blank']);
      expect(paused.sessions).toContainEqual(expect.objectContaining({ sessionId: 'blank', isScratch: true }));
      expect(JSON.stringify(paused.sessions)).not.toContain('/scratch');
      await (await start('workspace/unarchiveSession', { sessionId: 'keep' }))({ archivedSessionIds: [] });
      expect((await offline()).workspace).toMatchObject({ archivedSessionIds: [], pinnedSessionIds: ['created', 'blank'] });

      const old = await start('session/list');
      await (await start('session/list'))({ items: [
        entry('authoritative'), { ...entry('other'), spaceId: 'space-another' },
        { ...entry('peer'), shareSource: 'live-peer' }, { ...entry('bot'), botId: 'home' },
        { ...entry('retired'), visibilityState: 'retired' },
      ] });
      await old({ items });
      expect(await ids()).toEqual(['authoritative']);
      expect((await offline()).workspace).toMatchObject({ items: [], pinnedSessionIds: [], archivedSessionIds: [] });
    } finally {
      route.mockRestore();
      upstream.closeAllConnections();
      await new Promise<void>(resolve => upstream.close(() => resolve()));
    }
  });
});
