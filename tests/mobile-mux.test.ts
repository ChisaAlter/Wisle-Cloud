import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { afterEach, expect, it, vi } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import { MobileMuxLease, subscribeUpstreamMux } from '../src/modules/mobile-gateway/mux.js';

let server: WebSocketServer | undefined;
afterEach(async () => {
  if (!server) return;
  for (const ws of server.clients) ws.terminate();
  const listener = server;
  server = undefined;
  await new Promise<void>(resolve => listener.close(() => resolve()));
});

async function upstream(onFrame = vi.fn()) {
  server = new WebSocketServer({ host: '127.0.0.1', port: 0, path: '/api/remote.mux' });
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  const controller = new AbortController();
  const onError = vi.fn();
  const opens = new Map<string, unknown>();
  const connected = new Promise<WebSocket>(resolve => {
    server!.once('connection', ws => {
      ws.on('message', raw => {
        const msg = JSON.parse(raw.toString());
        opens.set(msg.endpoint, msg.payload);
        if (opens.size === 3) resolve(ws);
      });
    });
  });
  let id = 0;
  const ready = subscribeUpstreamMux({
    upstreamBaseUrl: `http://127.0.0.1:${port}`,
    actorUserId: 'actor', executionOwnerId: 'owner', spaceId: 'space', role: 'member',
    signal: controller.signal, onFrame, onError,
  }, () => ++id);
  const ws = await connected;
  const send = (streamId: string, type: string, value?: unknown) =>
    ws.send(JSON.stringify({ type, streamId, value }));
  const baseline = () => {
    send('mob_events', 'item', { type: 'ready', host: { home: '/private/home' } });
    send('mob_control', 'item', { type: 'baseline', value: { projections: [] } });
    send('mob_workspace', 'item', { type: 'baseline', value: { items: [] } });
  };
  return { ws, ready, controller, send, baseline, onFrame, onError, opens };
}

it('installs all streams and consumes private readiness frames before returning a subscription', async () => {
  const { ws, ready, controller, send, baseline, onFrame, onError, opens } = await upstream();
  expect(Object.fromEntries(opens)).toEqual({
    '$events': { args: {} }, 'session/control': { args: {} }, 'workspace/follow': { args: {} },
  });
  send('', 'mux/ready');
  baseline();
  const dispose = await ready;
  expect(onFrame.mock.calls.map(([frame]) => frame.envelope.payload.streamId)).toEqual([
    'mob_control', 'mob_workspace',
  ]);
  const closed = once(ws, 'close');
  controller.abort();
  dispose();
  await closed;
  expect(onError).not.toHaveBeenCalled();
});

it.each(['cancel', 'error', 'end', 'disconnect', 'abort', 'invalid'])(
  'rejects an incomplete subscription on %s without reporting an established outage', async mode => {
    const { ws, ready, controller, send, onError } = await upstream();
    const closed = once(ws, 'close');
    send('mob_control', 'item', { type: 'baseline' });
    if (mode === 'disconnect') ws.close();
    else if (mode === 'abort') controller.abort();
    else if (mode === 'invalid') ws.send('invalid');
    else send('mob_workspace', mode);
    await expect(ready).rejects.toMatchObject({ code: 'RUNTIME_UNAVAILABLE' });
    await closed;
    expect(onError).not.toHaveBeenCalled();
  },
);

it('fails before acknowledgement if applying the final baseline fails', async () => {
  const { ready, baseline, onError } = await upstream(vi.fn().mockImplementationOnce(() => {})
    .mockImplementationOnce(() => { throw new Error('cache failure'); }));
  baseline();
  await expect(ready).rejects.toMatchObject({ code: 'RUNTIME_UNAVAILABLE' });
  expect(onError).not.toHaveBeenCalled();
});

it('requires one reconnect when an established stream ends', async () => {
  const { ws, ready, send, baseline, onError } = await upstream();
  baseline();
  const stop = await ready;
  const closed = once(ws, 'close');
  send('mob_control', 'end');
  send('mob_workspace', 'cancel');
  await closed;
  stop();
  expect(onError).toHaveBeenCalledTimes(1);
  expect(onError).toHaveBeenCalledWith(expect.objectContaining({ code: 'RUNTIME_UNAVAILABLE' }));
});

it('retires pending work immediately and disposes late resources exactly once', async () => {
  const send = vi.fn();
  const lease = new MobileMuxLease('B', send);
  const cleanup = vi.fn();
  const late = vi.fn();
  let finish!: () => void;
  const startup = new Promise<void>(resolve => { finish = resolve; }).then(() => lease.use(late));
  const prepared = lease.prepare(startup);
  lease.use(cleanup);
  lease.forward({ id: 'pending' });
  lease.stop();
  lease.stop();
  await expect(prepared).rejects.toMatchObject({ name: 'AbortError' });
  await lease.ready;
  lease.forward({ id: 'stale' });
  expect(send).not.toHaveBeenCalled();
  expect(cleanup).toHaveBeenCalledTimes(1);
  finish();
  await startup;
  expect(late).toHaveBeenCalledTimes(1);
});

it('releases queued and live events in space order only after confirmation', async () => {
  const events: unknown[] = [];
  const lease = new MobileMuxLease('C', raw => events.push(JSON.parse(raw)));
  lease.forward(1);
  await lease.prepare(Promise.resolve());
  lease.forward(2);
  expect(events).toEqual([]);
  lease.activate();
  await lease.ready;
  lease.forward(3);
  lease.stop();
  lease.forward(4);
  expect(events).toEqual([1, 2, 3].map(payload => ({ type: 'dshd.host.mux.frame', spaceId: 'C', payload })));
});
