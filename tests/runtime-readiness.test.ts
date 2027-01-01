import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
import { probeRuntimeHealth } from '../src/modules/runtime/capabilities.js';
import {
  buildSelfHostedRunnerConfig, createDefaultRunnerSpawnFactory,
} from '../src/modules/runtime/self-hosted-runner.js';

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'wisle-runner-gate-'));
  const spec = buildSelfHostedRunnerConfig(createConfig({
    runnerWorkspaceRoot: root, runnerEntryPath: join(root, 'harness.mjs'),
    jwtSecret: 'runner-test-signing-secret-must-be-at-least-32-chars',
  }), {
    spaceId: 'space_ready', runnerId: 'runner_gate', executionOwnerId: 'owner', actorUserId: 'actor',
  });
  const close = () => rmSync(root, { recursive: true, force: true });
  return { spec, close };
}

describe('sandbox startup readiness', () => {
  it('does not publish a listening runner until its own session service and gateway are ready', async () => {
    const { spec, close } = setup();
    try {
      writeFileSync(spec.harnessEntryPath, `
        import { createServer } from 'node:http';
        let count = 0;
        createServer((req, res) => {
          res.setHeader('Content-Type', 'application/json');
          if (req.url !== '/healthz') return res.end(JSON.stringify({ count }));
          count++;
          res.end(JSON.stringify({
            ok: true, ready: count > 1, spaceId: count === 3 ? 'other' : process.env.WISLE_SPACE_ID,
            readyServices: { sessionController: count > 2, typertGateway: true },
          }));
        }).listen(Number(process.env.PORT), '127.0.0.1');
      `);
      const runner = await createDefaultRunnerSpawnFactory(5_000, 10)(spec);
      try {
        const observed = await fetch(runner.upstreamBaseUrl + '/requests');
        expect(await observed.json()).toEqual({ count: 4 });
      } finally {
        await runner.kill();
      }
    } finally {
      close();
    }
  });

  it('fails startup promptly when the configured executable cannot be started', async () => {
    const { spec, close } = setup();
    try {
      writeFileSync(spec.harnessEntryPath, '');
      await expect(createDefaultRunnerSpawnFactory()({
        ...spec, command: join(spec.dshHomeDir, 'missing-executable'),
      })).rejects.toMatchObject({ code: 'ENOENT' });
    } finally {
      close();
    }
  });

  it('accepts the embedded runner health contract and rejects unavailable or malformed services', async () => {
    const probe = (body: string, status = 200) => probeRuntimeHealth(
      'http://127.0.0.1', async () => new Response(body, { status }), AbortSignal.timeout(2_000),
    );
    expect(await probe('{"ok":true}')).toBe(true);
    expect(await probe('{"ok":true}', 503)).toBe(false);
    expect(await probe('{"ok":true,"readyServices":{}}')).toBe(false);
    expect(await probe('{"ok":false,"ready":true}')).toBe(false);
    expect(await probe('<html>Loading</html>')).toBe(false);
  });
});
