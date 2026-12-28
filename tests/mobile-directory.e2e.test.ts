import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, it, vi } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import { apiJson, nextWsJson, serveMuxBaselines, withTempCloudServer } from './helpers.js';

it('hides the stale runtime copy from mobile lists, direct RPCs and live frames after handoff', async () => {
  await withTempCloudServer({ config: { serverMode: 'self-hosted' } }, async ({ server }) => {
    const { baseUrl, ctx, wsBaseUrl } = server;
    const reg = await apiJson(baseUrl, '/api/v1/auth/register', {
      method: 'POST', body: { username: 'mobile_catalog', email: 'mobile_catalog@example.com', password: 'Password123!' },
    });
    const { accessToken, user: { id }, defaultSpace: { id: spaceId } } = reg.json.data;
    const sessions = ctx.services.session;
    const { sessionId: old } = sessions.createSession(id, spaceId, { title: 'Moving' });
    const visible = 'ses_visible';
    const calls: string[] = [];
    const upstream = createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      calls.push(request.method);
      const value = request.method === 'workspace.list'
        ? { items: [{ workspaceId: 'project', path: '/project', sessionIds: [old, visible] }],
          archivedSessionIds: [old], pinnedSessionIds: [old, visible] }
        : { items: [{ sessionId: old, title: 'Moved back' }, { sessionId: visible }] };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, value }));
    });
    const wss = new WebSocketServer({ server: upstream });
    wss.on('connection', ws => serveMuxBaselines(ws));
    upstream.listen(0, '127.0.0.1');
    await once(upstream, 'listening');
    const runtime = ctx.services.runtime;
    const actual = runtime.getRuntimeStatus(id, spaceId);
    const configured = { ...actual, state: 'running' as const,
      upstreamBaseUrl: 'http://127.0.0.1:' + (upstream.address() as AddressInfo).port };
    const status = vi.spyOn(runtime, 'getRuntimeStatus').mockReturnValue(configured);
    const ensure = vi.spyOn(runtime, 'ensureUpstreamForSpace').mockResolvedValue(configured);
    const ws = new WebSocket(wsBaseUrl + '/mobile/v2/ws', { headers: { authorization: 'Bearer ' + accessToken } });
    let serial = 0;
    const request = (method: string, payload = {}) => {
      const requestId = 'm' + ++serial;
      const response = nextWsJson(ws, frame => frame.payload?.requestId === requestId);
      const type = method === 'subscribe' ? 'dshd.host.mux.subscribe' : 'dshd.host.rpc.request';
      ws.send(JSON.stringify({ type, method, requestId, payload }));
      return response.then(frame => frame.payload);
    };
    try {
      await nextWsJson(ws, m => m.type === 'mobile.hello_ack');
      expect((await request('subscribe')).ok).toBe(true);
      expect((await request('session.list')).value.items.map((r: any) => r.sessionId)).toContain(old);
      if (ctx.dbHandle.dialect !== 'sqlite') throw new Error('expected sqlite');
      ctx.dbHandle.rawSqlite.prepare("UPDATE space_sessions SET active_host_kind='local', visibility_state='retired' WHERE id=?").run(old);
      for (const method of ['session.list', 'session.search']) {
        const result = await request(method);
        expect(result.value.items.map((r: any) => r.sessionId)).toEqual([visible]);
      }
      expect((await request('workspace.list')).value).toMatchObject({
        items: [{ workspaceId: 'project', sessionIds: [visible] }], archivedSessionIds: [], pinnedSessionIds: [visible],
      });
      const before = calls.length;
      expect(await request('session.history', { sessionId: old })).toMatchObject({ ok: false, code: 'SESSION_NOT_FOUND' });
      expect(await request('session.prompt', { args: { request: { address: { sessionId: old } } } }))
        .toMatchObject({ ok: false, code: 'SESSION_NOT_FOUND' });
      expect(calls).toHaveLength(before);

      const events: unknown[] = [];
      ws.on('message', raw => {
        const frame = JSON.parse(raw.toString());
        if (frame.type === 'dshd.host.mux.frame') events.push(frame.payload.envelope.payload);
      });
      const delivered = nextWsJson(ws, m => m.payload?.envelope?.payload?.type === 'session/projection');
      const [connection] = wss.clients;
      if (!connection) throw new Error('missing upstream mux');
      const send = (value: unknown) => connection.send(JSON.stringify(value));
      for (const sessionId of [old, visible]) {
        send({ type: 'host/session-added', sessionId });
        send({ type: 'item', streamId: 'mob_events', value: { type: 'emit', event: 'api-session/added', args: [{ sessionId }] } });
        send({ type: 'item', streamId: 'mob_control', value: { type: 'projection', sessionId,
          changes: [{ key: 'title', val: 'Updated' }] } });
      }
      await delivered;
      expect(events).toEqual([
        { type: 'host/session-added', sessionId: visible },
        { type: 'session/projection', sessionId: visible, key: 'title', value: 'Updated' },
      ]);
    } finally {
      ws.terminate();
      status.mockRestore();
      ensure.mockRestore();
      for (const socket of wss.clients) socket.terminate();
      wss.close();
      upstream.closeAllConnections();
      await new Promise<void>(resolve => upstream.close(() => resolve()));
    }
  });
});
