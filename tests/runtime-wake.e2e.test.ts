import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { createConfig } from '../src/config.js';
import { SelfHostedProcessSandboxDriver } from '../src/modules/runtime/sandbox-driver.js';
import { startWisleCloudServer } from '../src/server.js';
import { apiJson } from './helpers.js';

const jwtSecret = 'test-wake-restart-secret-for-local-runtimes';

it('reopens the same space after a server restart without trusting an old process address', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wisle-wake-test-'));
  const start = () => startWisleCloudServer({ config: {
    host: '127.0.0.1', port: 0, sqlitePath: join(dir, 'db.sqlite'), runnerWorkspaceRoot: join(dir, 'spaces'),
    serverMode: 'self-hosted', defaultExecutionMode: 'self_hosted_process', jwtSecret,
    credentialsMasterKey: Buffer.alloc(32, 0x42),
  } });
  let server = await start();
  try {
    const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
      method: 'POST', body: { username: 'wakeuser', email: 'wakeuser@example.com', password: 'Password123!' },
    });
    const { accessToken: token, defaultSpace: { id } } = reg.json.data;
    const runtime = (action: 'wake' | 'stop' | 'status') => apiJson(server.baseUrl,
      `/api/v1/spaces/${id}/runtime/${action}`, { method: action === 'status' ? 'GET' : 'POST', token });
    const first = await runtime('wake');
    expect(first.json.data).toMatchObject({ state: 'running', spaceId: id });
    const home = first.json.data.dshHomeDir;
    writeFileSync(join(home, 'retained.txt'), 'same space');
    for (const stopped of [true, false]) {
      if (stopped) expect((await runtime('stop')).json.data.state).toBe('stopped');
      await server.close();
      server = await start();
      const previous = (await runtime('status')).json.data;
      expect(['sleeping', 'stopped']).toContain(previous.state);
      for (const key of ['port', 'pid', 'upstreamBaseUrl']) expect(previous[key]).toBeUndefined();
      const [a, b] = await Promise.all([runtime('wake'), runtime('wake')]);
      expect(a.status).toBe(200);
      expect(b.status).toBe(200);
      expect(a.json.data).toMatchObject({ state: 'running', spaceId: id, dshHomeDir: home });
      expect(a.json.data.pid).toEqual(b.json.data.pid);
      expect(readFileSync(join(b.json.data.dshHomeDir, 'retained.txt'), 'utf8')).toBe('same space');
    }
  } finally {
    await server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it('exposes a pending launch once, leaves a failed one offline and lets the next request retry', async () => {
  const input = { spaceId: 'space', executionOwnerId: 'actor', actorUserId: 'actor' };
  const processHandle = {
    pid: 123, port: 12345, upstreamBaseUrl: 'http://127.0.0.1:12345',
    kill: vi.fn(async () => {}), onExit: vi.fn(),
  };
  let fail!: (error: Error) => void;
  const blocked = new Promise<never>((_, reject) => { fail = reject; });
  const spawnFactory = vi.fn().mockResolvedValueOnce(processHandle).mockReturnValueOnce(blocked)
    .mockResolvedValueOnce(processHandle);
  const driver = new SelfHostedProcessSandboxDriver(createConfig({ jwtSecret }), { spawnFactory });
  try {
    await driver.start(input);
    await driver.stop(input.spaceId);
    const first = driver.wake(input.spaceId, input.actorUserId);
    const second = driver.wake(input.spaceId, input.actorUserId);
    const results = Promise.allSettled([first, second]);
    const pending = driver.getLiveDescriptor(input.spaceId);
    fail(new Error('unavailable'));
    expect((await results).map(result => result.status)).toEqual(['rejected', 'rejected']);
    expect(spawnFactory).toHaveBeenCalledTimes(2);
    expect(pending?.state).toBe('starting');
    expect(pending?.upstreamBaseUrl).toBeUndefined();
    expect(driver.getLiveDescriptor(input.spaceId)?.state).toBe('stopped');
    expect((await driver.wake(input.spaceId, input.actorUserId)).state).toBe('running');
    expect(spawnFactory).toHaveBeenCalledTimes(3);
  } finally {
    await driver.closeAll();
  }
});
