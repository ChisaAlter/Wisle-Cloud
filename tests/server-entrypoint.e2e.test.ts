import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

it('starts the server through a linked release and shuts down cleanly', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wisle-release-'));
  const release = join(dir, 'current');
  try {
    symlinkSync(fileURLToPath(new URL('../src', import.meta.url)), release, 'junction');
    const child = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), join(release, 'server.ts')], {
      cwd: dir,
      env: {
        PATH: process.env.PATH, HOME: dir, NODE_ENV: 'test',
        WISLE_HOST: '127.0.0.1', WISLE_PORT: '0', WISLE_SERVER_ID: 'srv_linked_release',
        WISLE_SERVER_MODE: 'self-hosted', WISLE_DB_DIALECT: 'sqlite',
        WISLE_SQLITE_PATH: join(dir, 'db.sqlite'), WISLE_JWT_SECRET: 'temporary-test-secret-for-linked-release',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const closed = once(child, 'close');
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const limit = setTimeout(() => child.kill('SIGKILL'), 30_000);
    try {
      let stdout = '';
      const url = await new Promise<string>((resolve, reject) => {
        child.stdout.setEncoding('utf8').on('data', chunk => {
          stdout += chunk;
          const base = stdout.match(/listening on (http:\/\/127\.0\.0\.1:\d+) /)?.[1];
          if (base) resolve(base);
        });
        void closed.then(([code]) => reject(new Error(`Exited before listening (${code}): ${stderr}`)), reject);
      });
      const res = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(5000) });
      expect(await res.json()).toMatchObject({ ok: true, serverId: 'srv_linked_release' });
      const caps = await fetch(`${url}/api/v1/capabilities`, { signal: AbortSignal.timeout(5000) });
      expect(caps.status).toBe(200);
      expect(await caps.json()).toMatchObject({
        data: {
          serverId: 'srv_linked_release',
          protocolVersion: '2.0',
          features: { executionSwitches: true },
          supportedFeatures: expect.arrayContaining(['executionSwitches']),
        },
      });
      child.kill('SIGTERM');
      const [code, signal] = await closed;
      if (process.platform !== 'win32') expect({ code, signal }).toEqual({ code: 0, signal: null });
    } finally {
      clearTimeout(limit);
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      await closed;
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 40_000);
