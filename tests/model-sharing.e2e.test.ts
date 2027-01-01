import { describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { apiJson, nextWsJson, waitForWsOpen, withTempCloudServer, type TestHarness } from './helpers.js';

type Server = TestHarness['server'];

async function register(server: Server, username: string) {
  const result = await apiJson(server.baseUrl, '/api/v1/auth/register', {
    method: 'POST', body: { username, email: `${username}@example.com`, password: 'password123' },
  });
  const { accessToken, defaultSpace, user } = result.json.data;
  return { token: String(accessToken), space: String(defaultSpace.id), user: String(user.id) };
}

async function tunnel(server: Server, token: string, spaceId: string) {
  const result = await apiJson(server.baseUrl, '/api/v1/devices/register', {
    method: 'POST', token,
    body: { spaceId, name: 'Desktop', platform: 'win32', arch: 'x64', clientVersion: '0.4.0' },
  });
  const { deviceId, deviceSecret } = result.json.data;
  const socket = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
  await waitForWsOpen(socket);
  const send = (msg: object) => socket.send(JSON.stringify(msg));
  const ack = nextWsJson(socket, msg => msg.type === 'device.hello_ack');
  send({ type: 'device.hello', deviceId, deviceSecret, clientVersion: '0.4.0', protocolVersion: '1.0' });
  await ack;
  return {
    deviceId, socket, send,
    next: (type = 'modelRelayResponse') => nextWsJson(socket, msg => msg.type === type),
    async list() {
      const reply = nextWsJson(socket, msg => msg.type === 'modelRelayList');
      send({ type: 'modelRelayList', requestId: 'list' });
      return (await reply).models;
    },
  };
}

function client(server: Server, token: string, space: string) {
  return (suffix = '', method = 'GET', body?: object) =>
    apiJson(server.baseUrl, `/api/v1/spaces/${space}/models${suffix}`, {
      token, method, body, headers: { 'x-wisle-space-id': space },
    });
}

describe('account space model sharing', () => {
  it('isolates same-space members, encrypts credentials and syncs changes between sessions', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const alice = await register(server, 'alice');
      const bob = await register(server, 'bobby');
      const login = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST', body: { usernameOrEmail: 'alice', password: 'password123' },
      });
      const identity = server.ctx.services.identity;
      const space = identity.createTeamSpace(alice.user, { name: 'Design' }).id;
      identity.upsertSpaceMember(alice.user, space, bob.user, 'member');
      const a = client(server, alice.token, space);
      const b = client(server, bob.token, space);
      const other = client(server, alice.token, alice.space);
      const second = client(server, login.json.data.accessToken, space);
      const key = 'model-secret-not-for-logs';
      const config = {
        label: 'Provider', baseUrl: 'https://api.openai.com/v1', apiFormat: 'openai',
        models: [{ id: 'chat', label: 'Chat', apiKey: key }], enabled: true,
      };
      const logs = (['error', 'warn', 'info', 'log', 'debug'] as const).map(method => vi.spyOn(console, method));
      try {
        expect((await a('/settings')).json.data).toEqual({ enabled: true });
        expect((await b('/settings')).json.data).toEqual({ enabled: true });
        await a('/settings', 'PUT', { enabled: false });
        expect((await b('/settings')).json.data).toEqual({ enabled: true });
        expect((await a('/settings')).json.data).toEqual({ enabled: false });
        expect((await a('/one', 'PUT', { ...config, apiKey: key })).status).toBe(403);
        for (const call of [a, b, other]) {
          expect((await call('/settings', 'PUT', { enabled: true })).status).toBe(200);
        }
        expect((await a('/one', 'PUT', { ...config, apiKey: key, baseUrl: 'https://127.0.0.1' })).status).toBe(400);
        const created = await a('/one', 'PUT', { ...config, apiKey: key });
        expect(created.json.data).toMatchObject({ id: 'one', version: 1, hasCredential: true });
        expect(JSON.stringify(created)).not.toContain(key);
        const list = await second();
        expect(list.json.data.models).toEqual([created.json.data]);
        expect(JSON.stringify(list)).not.toContain(key);
        const db = server.ctx.dbHandle;
        if (db.dialect !== 'sqlite') throw new Error('Expected SQLite');
        const row = db.rawSqlite.prepare('SELECT * FROM space_models').get();
        expect(JSON.stringify(row)).not.toContain(key);
        expect((await second('/one/credential')).json.data).toEqual({ id: 'one', version: 1, apiKey: key });
        for (const denied of [b, other]) {
          expect((await denied('/one/credential')).status).toBe(404);
          expect((await denied('/one', 'DELETE')).status).toBe(404);
          expect((await denied()).json.data.models).toEqual([]);
        }
        expect((await client(server, bob.token, alice.space)('/one/credential')).status).toBe(403);
        expect((await a('/one', 'PUT', { ...config, baseUrl: 'https://api.anthropic.com' })).status).toBe(400);
        expect((await a('/one', 'PUT', config)).json.data.version).toBe(2);
        expect((await second('?sinceVersion=1')).json.data.models[0].version).toBe(2);
        expect((await second('/one/credential')).json.data.apiKey).toBe(key);
        await a('/settings', 'PUT', { enabled: false });
        expect((await second('/one/credential')).status).toBe(403);
        expect((await a('/one', 'DELETE')).json.data.version).toBe(3);
        await a('/settings', 'PUT', { enabled: true });
        expect((await second('?sinceVersion=2')).json.data).toMatchObject({
          version: 3, deleted: [{ id: 'one', version: 3 }], models: [],
        });
        expect((await second('/one/credential')).status).toBe(404);
        expect(JSON.stringify(logs.map(log => log.mock.calls))).not.toContain(key);
      } finally {
        logs.forEach(log => log.mockRestore());
      }
    });
  });

  it('routes only between authenticated owner sockets in one space, expires and revokes registrations', async () => {
    let now = Date.now();
    await withTempCloudServer({ now: () => now }, async ({ server }) => {
      const alice = await register(server, 'alice');
      const bob = await register(server, 'bobby');
      const identity = server.ctx.services.identity;
      const space = identity.createTeamSpace(alice.user, { name: 'Design' }).id;
      identity.upsertSpaceMember(alice.user, space, bob.user, 'member');
      const api = client(server, alice.token, space);
      for (const call of [api, client(server, bob.token, space), client(server, alice.token, alice.space)]) {
        await call('/settings', 'PUT', { enabled: true });
      }
      const source = await tunnel(server, alice.token, space);
      const caller = await tunnel(server, alice.token, space);
      const outsider = await tunnel(server, bob.token, space);
      const other = await tunnel(server, alice.token, alice.space);
      const model = {
        relayKey: `${source.deviceId}:magpie:chat`, sourceDeviceId: source.deviceId,
        providerKind: 'magpie', label: 'Chat', modelId: 'chat', capabilities: { stream: true },
      };
      const publish = () => source.send({ type: 'modelRelayRegister', models: [{ ...model, baseUrl: 'http://localhost' }] });
      const request = {
        type: 'modelRelayRequest', requestId: 'call', targetDeviceId: source.deviceId,
        relayKey: model.relayKey, modelId: 'chat', payload: { messages: [{ role: 'user', content: 'Hello' }] },
      };
      try {
        publish();
        expect(await source.list()).toHaveLength(1);
        expect(await caller.list()).toEqual([{ ...model, execution: 'relay', lastSeenAt: new Date(now).toISOString() }]);
        expect((await api()).json.data.relays).toHaveLength(1);
        for (const blocked of [outsider, other]) {
          expect(await blocked.list()).toEqual([]);
          const reply = blocked.next();
          blocked.send(request);
          expect((await reply).error).toBe('MODEL_SOURCE_OFFLINE');
        }
        const inbound = source.next('modelRelayRequest');
        caller.send(request);
        const forwarded = await inbound;
        expect(forwarded.requestId).not.toBe('call');
        expect(forwarded).toMatchObject({ actorUserId: alice.user, spaceId: space });
        const response = { type: 'modelRelayResponse', requestId: forwarded.requestId };
        const first = caller.next();
        outsider.send({ ...response, done: true });
        await outsider.list();
        source.send({ ...response, delta: { content: 'Hello' }, done: false });
        expect(await first).toMatchObject({ requestId: 'call', done: false, delta: { content: 'Hello' } });
        const last = caller.next();
        source.send({ ...response, done: true });
        expect(await last).toMatchObject({ requestId: 'call', done: true });
        const stalled = source.next('modelRelayRequest');
        const timeout = caller.next();
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
        try {
          caller.send(request);
          await stalled;
          vi.advanceTimersByTime(120_000);
        } finally {
          vi.useRealTimers();
        }
        expect(await timeout).toMatchObject({ requestId: 'call', done: true, error: 'MODEL_RELAY_TIMEOUT' });
        now += 180_000;
        expect(await caller.list()).toEqual([]);
        const expired = caller.next();
        caller.send(request);
        expect((await expired).error).toBe('MODEL_SOURCE_OFFLINE');
        publish();
        expect(await source.list()).toHaveLength(1);
        await api('/settings', 'PUT', { enabled: false });
        expect(await caller.list()).toHaveLength(1);
        await api('/settings', 'PUT', { enabled: true });
        expect(await caller.list()).toHaveLength(1);
        source.send({ type: 'modelRelayRegister', models: [] });
        expect(await source.list()).toEqual([]);
        expect(await caller.list()).toEqual([]);
        publish();
        expect(await source.list()).toHaveLength(1);
        const started = source.next('modelRelayRequest');
        const offline = caller.next();
        caller.send(request);
        await started;
        source.socket.close();
        expect((await offline).error).toBe('MODEL_SOURCE_OFFLINE');
      } finally {
        for (const peer of [source, caller, outsider, other]) peer.socket.close();
      }
    });
  });

  it('unregisters one device relay without clearing or blocking peer device relays', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const alice = await register(server, 'alice');
      const space = alice.space;
      const a = client(server, alice.token, space);
      const sourceA = await tunnel(server, alice.token, space);
      const sourceB = await tunnel(server, alice.token, space);
      const caller = await tunnel(server, alice.token, space);
      const modelFor = (deviceId: string, id: string) => ({
        relayKey: `${deviceId}:magpie:${id}`, sourceDeviceId: deviceId,
        providerKind: 'magpie', label: id, modelId: id, capabilities: { stream: true },
      });
      const modelA = modelFor(sourceA.deviceId, 'model-a');
      const modelB = modelFor(sourceB.deviceId, 'model-b');
      try {
        sourceA.send({ type: 'modelRelayRegister', models: [modelA] });
        sourceB.send({ type: 'modelRelayRegister', models: [modelB] });
        expect(await sourceB.list()).toHaveLength(2);

        sourceA.send({ type: 'modelRelayRegister', models: [] });
        const aView = await sourceA.list() as Array<{ sourceDeviceId: string }>;
        expect(aView.map(m => m.sourceDeviceId)).toEqual([sourceB.deviceId]);
        const remaining = await caller.list() as Array<{ sourceDeviceId: string }>;
        expect(remaining).toHaveLength(1);
        expect(remaining[0]?.sourceDeviceId).toBe(sourceB.deviceId);

        const offlineA = caller.next();
        caller.send({
          type: 'modelRelayRequest', requestId: 'to-a', targetDeviceId: sourceA.deviceId,
          relayKey: modelA.relayKey, modelId: 'model-a', payload: { messages: [{ role: 'user', content: 'ping' }] },
        });
        expect(await offlineA).toMatchObject({ requestId: 'to-a', done: true, error: 'MODEL_SOURCE_OFFLINE' });

        await a('/settings', 'PUT', { enabled: false });
        const incomingB = sourceB.next('modelRelayRequest');
        const replyB = caller.next();
        caller.send({
          type: 'modelRelayRequest', requestId: 'to-b', targetDeviceId: sourceB.deviceId,
          relayKey: modelB.relayKey, modelId: 'model-b', payload: { messages: [{ role: 'user', content: 'ping' }] },
        });
        const forwarded = await incomingB;
        expect(forwarded.requestId).not.toBe('to-b');
        sourceB.send({ type: 'modelRelayResponse', requestId: forwarded.requestId, done: true, delta: { ok: true } });
        expect(await replyB).toMatchObject({ requestId: 'to-b', done: true, delta: { ok: true } });
        expect((await caller.list())).toHaveLength(1);
      } finally {
        for (const peer of [sourceA, sourceB, caller]) peer.socket.close();
      }
    });
  });

  it('defaults model sharing ON only when never explicitly set and respects persisted opt-out across sessions', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const alice = await register(server, 'carol');
      const bob = await register(server, 'dave');
      const a = client(server, alice.token, alice.space);
      const secondLogin = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST', body: { usernameOrEmail: 'carol', password: 'password123' },
      });
      const a2 = client(server, String(secondLogin.json.data.accessToken), alice.space);
      const db = server.ctx.dbHandle;
      if (db.dialect !== 'sqlite') throw new Error('Expected SQLite');

      expect((await a('/settings')).json.data).toEqual({ enabled: true });
      const rowCountBefore = db.rawSqlite.prepare('SELECT COUNT(*) AS n FROM model_sharing WHERE user_id = ?').get(alice.user) as { n: number };
      expect(rowCountBefore.n).toBe(0);

      expect((await a('/settings', 'PUT', { enabled: false })).status).toBe(200);
      expect((await a2('/settings')).json.data).toEqual({ enabled: false });
      const stored = db.rawSqlite.prepare('SELECT enabled FROM model_sharing WHERE user_id = ? AND space_id = ?').get(alice.user, alice.space) as { enabled: number };
      expect(stored.enabled).toBe(0);

      expect((await a('/settings', 'PUT', { enabled: true })).status).toBe(200);
      expect((await a2('/settings')).json.data).toEqual({ enabled: true });

      expect((await client(server, bob.token, alice.space)('/settings')).status).toBe(403);
      expect((await client(server, bob.token, bob.space)('/settings')).json.data).toEqual({ enabled: true });
    });
  });
});
