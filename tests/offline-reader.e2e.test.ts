import { describe, expect, it } from 'vitest';
import { apiJson, withTempCloudServer } from './helpers.js';

describe('stopped workspace directory and journal', () => {
  it('reads control-plane history in order and never wakes the runtime or exposes private or retired rows', async () => {
    await withTempCloudServer({ config: { serverMode: 'self-hosted' } }, async ({ server }) => {
      const { baseUrl, ctx } = server;
      async function account(username: string) {
        const reg = await apiJson(baseUrl, '/api/v1/auth/register', {
          method: 'POST', body: { username, email: username + '@example.com', password: 'Password123!' },
        });
        expect(reg.status).toBe(201);
        return reg.json.data;
      }
      const owner = await account('offline_owner');
      const other = await account('offline_other');
      const token = owner.accessToken;
      const spaceId = owner.defaultSpace.id;
      const root = `/api/v1/spaces/${spaceId}`;
      const endpoint = root + '/runtime/offline';
      const create = await apiJson(baseUrl, root + '/sessions', {
        token, method: 'POST', body: { title: 'Stopped' },
      });
      const { sessionId } = create.json.data;
      const read = endpoint + '?sessionId=' + sessionId;
      const status = async () => (await apiJson(baseUrl, root + '/runtime/status', { token })).json.data;
      const before = await status();
      expect(before.state).toBe('stopped');
      for (const text of ['first', 'last']) {
        const event = await apiJson(baseUrl, root + '/sessions/' + sessionId + '/events', {
          token, method: 'POST', body: { type: 'user/message', data: { text } },
        });
        expect(event.status).toBe(201);
      }
      const { session } = ctx.services;
      session.catalog.remember(spaceId, [{ sessionId, workspaceId: 'project', cwd: '/project', title: 'Stopped', updatedAtMs: 1, blank: false, isScratch: false }]);
      session.upsertSpaceWorkspaces(spaceId, [
        { workspaceId: 'project', title: 'project', path: '/project', sessionIds: [sessionId] },
      ]);
      const list = await apiJson(baseUrl, endpoint, { token });
      expect(list.json.data).toMatchObject({
        wakeAvoided: true, billedMilliCredits: 0, spaceId, sessions: [{ sessionId, workspaceId: 'project' }],
        workspace: { items: [{ workspaceId: 'project', sessionIds: [sessionId] }] },
      });
      expect(list.json.data.sessions).toHaveLength(1);
      expect(JSON.stringify(list.json.data)).not.toContain('user/message');
      const snapshot = await apiJson(baseUrl, read, { token });
      expect(snapshot.json.data).toMatchObject({
        wakeAvoided: true, billedMilliCredits: 0,
        frame: { type: 'snapshot', header: { id: sessionId }, cursor: 1, records: [
          { event: { type: 'user/message', seq: 0, data: { text: 'first' } } },
          { event: { type: 'user/message', seq: 1, data: { text: 'last' } } },
        ] },
      });
      for (const path of [endpoint, read]) {
        const foreign = await apiJson(baseUrl, path, { token: other.accessToken });
        expect([403, 404]).toContain(foreign.status);
        expect(JSON.stringify(foreign.json)).not.toContain('user/message');
        const mismatch = await apiJson(baseUrl, path, { token, headers: { 'X-Wisle-Tenant-Id': 'tnt_unrelated' } });
        expect([400, 403, 404]).toContain(mismatch.status);
      }
      if (ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected an isolated SQLite database');
      for (const [state, ownerTag, host] of [
        ['staging', null, 'cloud'], ['retired', null, 'cloud'], ['active', 'dsh-bots:home', 'cloud'], ['active', null, 'local'],
      ] as const) {
        ctx.dbHandle.rawSqlite.prepare('UPDATE space_sessions SET visibility_state = ?, owner_tag = ?, active_host_kind = ? WHERE id = ?')
          .run(state, ownerTag, host, sessionId);
        const catalog = await apiJson(baseUrl, endpoint, { token });
        expect(catalog.json.data.sessions).toEqual([]);
        expect(catalog.json.data.workspace.items).toEqual([]);
        expect((await apiJson(baseUrl, read, { token })).status).toBe(404);
      }
      expect(await status()).toEqual(before);
    });
  });
});
