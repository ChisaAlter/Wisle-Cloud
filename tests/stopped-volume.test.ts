import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it, vi } from 'vitest';
import { createConfig } from '../src/config.js';
import {
  DockerSandboxDriver, getSandboxContainerName, getSandboxVolumeName,
  SANDBOX_INTERNAL_TOKEN_HEADER, SANDBOX_SPACE_ID_HEADER, type DockerCommandExecutor,
} from '../src/modules/runtime/docker-sandbox-driver.js';
import {
  exportActiveSessionFromSandbox, discardStagedSessionInSandbox,
} from '../src/modules/runtime/session-materializer.js';

const pluginUrl = new URL('../docker/wisle-sandbox-plugin/index.mjs', import.meta.url);
const entry = fileURLToPath(new URL('volume-reader.mjs', pluginUrl));
const config = createConfig({ jwtSecret: 'stopped-volume-test-secret-never-share', sandboxHealthTimeoutMs: 5000 });
const common = { watchIntervalMs: 0, billingTickMs: 0 };
const spaceId = 'spc_cold_reader';
const sessionId = 'session_cold';
const operationId = 'op_cold';
const scope = { spaceId, operationId, sessionId };
const missing = { exitCode: 1, stdout: '', stderr: 'No such container' };
const ok = { exitCode: 0, stdout: '', stderr: '' };

describe('stopped sandbox volume', () => {
  it('runs the shipped maintenance entry against a real journal, enforces scope and releases the writer on abort', async () => {
    const plugin = await import(pluginUrl.href);
    const dshHome = realpathSync(mkdtempSync(join(tmpdir(), 'wisle-volume-')));
    const cwd = join(dshHome, 'workspace', 'projects', 'last-project');
    mkdirSync(cwd, { recursive: true });
    const latest = '最新的文件 🐋';
    writeFileSync(join(cwd, 'notes.txt'), latest);
    const events = [
      { type: 'model/selection', seq: 0, time: 10, data: { provider: 'deepseek-official', model: 'deepseek-flash' } },
      { type: 'user/message', seq: 1, time: 20, data: { text: 'newest' } },
    ];
    plugin.openRunnerJournal(dshHome, { cwd, sessionId, events });
    const commands: string[] = [];
    const tokens = new Set<string>();
    const beforeStartInLock = vi.fn(() => { throw new Error('blocked wake'); });
    const onSandboxSessionEnded = vi.fn();
    let child: ChildProcess | undefined;
    let name = '';
    const stopReader = async () => {
      if (child && child.exitCode === null && child.signalCode === null) {
        const closed = once(child, 'close');
        child.kill();
        await closed;
      }
      child = undefined;
    };
    const executor: DockerCommandExecutor = async (_bin, args) => {
      commands.push(args[0]!);
      if (args[0] === 'inspect') {
        expect(args[1]).toBe(getSandboxContainerName(spaceId));
        return missing;
      }
      if (args[0] === 'run') {
        name = args[args.indexOf('--name') + 1]!;
        expect(name).toMatch(/^wisle-reader-/);
        expect(args).toContain('--read-only');
        expect(args).toContain('--rm');
        expect(args).toContain('--cap-drop=ALL');
        expect(args).not.toContain(config.jwtSecret);
        expect(args.at(-1)).toMatch(/wisle-sandbox-plugin\/volume-reader\.mjs$/);
        const preview = args.includes('WISLE_VOLUME_ACTION=preview');
        expect(args[args.indexOf('-v') + 1]).toBe(getSandboxVolumeName(spaceId) + ':/home/wisle/.dsh' + (preview ? ':ro' : ''));
        const port = args[args.indexOf('-p') + 1]!;
        expect(port).toMatch(/^127\.0\.0\.1:\d+:\d+$/);
        const env = Object.fromEntries(args.filter((_, i) => args[i - 1] === '-e').map(v => v.split('=')));
        expect(env.WISLE_SANDBOX_INTERNAL_TOKEN).toMatch(/^[a-f0-9]{64}$/);
        expect(env.WISLE_RUNNER_TOKEN).toBeUndefined();
        tokens.add(env.WISLE_SANDBOX_INTERNAL_TOKEN);
        // Use a real child, HTTP transport and disk. Only Docker's container/port mapping is substituted here.
        child = spawn(process.execPath, [entry], {
          env: { ...env, DSH_HOME: dshHome, PORT: port.split(':')[1] },
          stdio: ['ignore', 'ignore', 'inherit'],
        });
        return { ...ok, stdout: name };
      }
      expect(args).toEqual(['rm', '-f', name]);
      await stopReader();
      return ok;
    };
    const driver = new DockerSandboxDriver(config, { ...common, executor, beforeStartInLock, onSandboxSessionEnded });
    try {
      await driver.withStoppedVolume({ ...scope, action: 'preview' }, async endpoint => {
        const post = (body: object, route = 'preview') => fetch(endpoint.upstreamBaseUrl + '/_wisle/sessions/' + route, {
          method: 'POST', headers: {
            [SANDBOX_INTERNAL_TOKEN_HEADER]: endpoint.internalToken, [SANDBOX_SPACE_ID_HEADER]: spaceId,
          },
          body: JSON.stringify(body),
        });
        expect((await post({ sessionId: 'other', operationId })).status).toBe(403);
        expect((await post({ sessionId, operationId: 'other' })).status).toBe(403);
        expect((await post({ sessionId, freezeOperationId: operationId, includeWorkspace: true }, 'export-active')).status).toBe(403);
        const result = await post({ operationId, sessionId });
        expect(result.status).toBe(200);
        expect(await result.json()).toMatchObject({
          type: 'snapshot', header: { id: sessionId }, cursor: 1, records: events.map(event => ({ type: 'event', event })),
        });
        plugin.assertSessionWritable(dshHome, sessionId);
      });
      const result = await driver.withStoppedVolume({ ...scope, action: 'export' }, async endpoint => {
        const post = (body: object, token = endpoint.internalToken, target = spaceId) =>
          fetch(endpoint.upstreamBaseUrl + '/_wisle/sessions/export-active', {
            method: 'POST', headers: { [SANDBOX_INTERNAL_TOKEN_HEADER]: token, [SANDBOX_SPACE_ID_HEADER]: target },
            body: JSON.stringify(body),
          });
        const input = { sessionId, freezeOperationId: operationId, includeWorkspace: true };
        expect((await post(input, '')).status).toBe(401);
        expect((await post(input, endpoint.internalToken, 'other')).status).toBe(403);
        expect((await post({ ...input, sessionId: 'other' })).status).toBe(403);
        expect((await post({ ...input, freezeOperationId: 'other' })).status).toBe(403);
        expect((await post({ ...input, upToSeq: 0 })).status).toBe(403);
        expect(await discardStagedSessionInSandbox({ ...endpoint, ...scope, expectedFreezeOperationId: operationId })).toBeNull();
        return exportActiveSessionFromSandbox({ ...endpoint, ...input, spaceId });
      });
      expect(result.outcome).toBe('exported');
      if (result.outcome !== 'exported') throw new Error(result.outcome);
      expect(result.data).toMatchObject({ frozen: true, freezeOperationId: operationId, events, tailSeq: 1 });
      expect(result.data.workspaceSnapshot).toMatchObject({ fileCount: 1, totalBytes: Buffer.byteLength(latest) });
      const bytes = gunzipSync(Buffer.from(result.data.workspaceSnapshot!.archiveBase64, 'base64'));
      expect(bytes.toString()).toContain(Buffer.from(latest).toString('base64'));
      expect(() => plugin.assertSessionWritable(dshHome, sessionId)).toThrow();
      expect(beforeStartInLock).not.toHaveBeenCalled();
      expect(onSandboxSessionEnded).not.toHaveBeenCalled();
      const aborted = await driver.withStoppedVolume({ ...scope, action: 'discard' }, async endpoint => {
        const res = await discardStagedSessionInSandbox({
          ...endpoint, ...scope, expectedFreezeOperationId: operationId, unfreezeSessionId: sessionId,
        });
        return res;
      });
      expect(aborted).toMatchObject({ ok: true, discarded: true, operationId, unfrozen: true });
      plugin.assertSessionWritable(dshHome, sessionId);
      expect(commands).toEqual(['inspect', 'run', 'rm', 'inspect', 'run', 'rm', 'inspect', 'run', 'rm']);
      expect(tokens.size).toBe(3);
      expect(beforeStartInLock).not.toHaveBeenCalled();
      expect(onSandboxSessionEnded).not.toHaveBeenCalled();
    } finally {
      await stopReader();
      await driver.closeAll();
      rmSync(dshHome, { recursive: true, force: true });
    }
  });

  it.each([
    ['running', { ...ok, stdout: JSON.stringify([{ State: { Running: true, Status: 'running' } }]) }],
    ['unknown', { ...missing, stderr: 'engine offline' }],
  ] as const)('refuses a %s owner before mounting its files', async (_, response) => {
    const executor = vi.fn(async () => response);
    const driver = new DockerSandboxDriver(config, { ...common, executor });
    try {
      const use = vi.fn();
      await expect(driver.withStoppedVolume({ ...scope, action: 'export' }, use)).rejects.toMatchObject({ code: 'RUNTIME_UNAVAILABLE' });
      expect(executor).toHaveBeenCalledTimes(1);
      expect(use).not.toHaveBeenCalled();
    } finally {
      await driver.closeAll();
    }
  });

  it.each(['export', 'preview'] as const)('serializes a concurrent wake and cleans up the HTTP Engine job after %s failure', async action => {
    const steps: string[] = [];
    let jobId = '';
    const fetchImpl: typeof fetch = async (url, init) => {
      const { pathname } = new URL(String(url));
      if (pathname.endsWith('/json')) return new Response(null, { status: 404 });
      if (pathname === '/containers/create') {
        const spec = JSON.parse(String(init?.body));
        expect(spec.Entrypoint).toEqual(['node']);
        expect(spec.Cmd[0]).toMatch(/\/volume-reader\.mjs$/);
        expect(spec.Labels['wisle.managed']).toBeUndefined();
        expect(spec.HostConfig).toMatchObject({
          AutoRemove: true, ReadonlyRootfs: true, CapDrop: ['ALL'], LogConfig: { Type: 'none' },
          Binds: [getSandboxVolumeName(spaceId) + ':/home/wisle/.dsh' + (action === 'preview' ? ':ro' : '')],
        });
        jobId = spec.Labels['wisle.volume_job'];
        steps.push('create');
        return Response.json({ Id: 'job' }, { status: 201 });
      }
      if (pathname === '/containers/job/start') return new Response(null, { status: 204 });
      if (pathname === '/_wisle/volume-health') return Response.json({ jobId });
      if (init?.method === 'DELETE' && pathname === '/containers/wisle-reader-' + jobId) {
        steps.push('removed');
        return new Response(null, { status: 204 });
      }
      throw new Error('Unexpected engine call ' + pathname);
    };
    const driver = new DockerSandboxDriver(config, {
      ...common, fetchImpl, dockerEngineUrl: 'http://engine.local', portAllocator: async () => 41111,
      beforeStartInLock() { steps.push('wake'); throw new Error('no credits'); },
    });
    let wake: Promise<unknown> | undefined;
    try {
      await expect(driver.withStoppedVolume({ ...scope, action }, async () => {
        wake = driver.start({ spaceId, actorUserId: 'user', executionOwnerId: 'user' })
          .catch((err: Error) => err.message);
        await new Promise(resolve => setImmediate(resolve));
        steps.push('read');
        throw new Error('export failed');
      })).rejects.toThrow('export failed');
      expect(await wake).toBe('no credits');
      expect(steps).toEqual(['create', 'read', 'removed', 'wake']);
    } finally {
      await driver.closeAll();
    }
  });

  it.each([{ ok: true }, { ok: true, discarded: true, operationId: 'other' },
    { ok: true, discarded: true, operationId, alreadyActivated: true }])('rejects an unconfirmed cleanup %#', async reply => {
    expect(await discardStagedSessionInSandbox({ upstreamBaseUrl: 'http://reader', spaceId, operationId,
      fetchImpl: async () => Response.json(reply) })).toBeNull();
  });
});
