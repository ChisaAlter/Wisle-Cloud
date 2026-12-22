import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import type { DockerCommandExecutor } from '../src/modules/runtime/docker-sandbox-driver.js';
import { apiJson, withTempCloudServer } from './helpers.js';

function createFakeDockerExecutor() {
  const commands: string[][] = [];
  const containers = new Map<
    string,
    { id: string; running: boolean; status: string; hostIp: string; hostPort: number; args: string[] }
  >();

  const executor: DockerCommandExecutor = async (_bin, args) => {
    commands.push([...args]);
    const sub = args[0];

    if (sub === 'run') {
      const nameIdx = args.indexOf('--name');
      const containerName = nameIdx !== -1 ? args[nameIdx + 1]! : 'unknown';
      const pIdx = args.indexOf('-p');
      const portSpec = pIdx !== -1 ? args[pIdx + 1]! : '127.0.0.1:49000:8788';
      const [hostIp, hostPortStr] = portSpec.split(':');
      const id = `cid_${containerName}_${commands.length}`;
      containers.set(containerName, {
        id,
        running: true,
        status: 'running',
        hostIp: hostIp ?? '127.0.0.1',
        hostPort: Number(hostPortStr),
        args: [...args],
      });
      return { stdout: `${id}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'start') {
      const containerName = args[1] ?? '';
      const existing = containers.get(containerName);
      if (!existing) return { stdout: '', stderr: `No such container: ${containerName}`, exitCode: 1 };
      existing.running = true;
      existing.status = 'running';
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'stop') {
      const containerName = args[args.length - 1] ?? '';
      const existing = containers.get(containerName);
      if (!existing) return { stdout: '', stderr: `No such container: ${containerName}`, exitCode: 1 };
      existing.running = false;
      existing.status = 'exited';
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'inspect') {
      const containerName = args[args.length - 1] ?? '';
      const existing = containers.get(containerName);
      if (!existing) return { stdout: '', stderr: `Error: No such object: ${containerName}`, exitCode: 1 };
      return {
        stdout: JSON.stringify([
          {
            Id: existing.id,
            State: {
              Running: existing.running,
              Status: existing.status,
              ExitCode: 0,
              FinishedAt: existing.running ? '0001-01-01T00:00:00Z' : new Date().toISOString(),
            },
            NetworkSettings: {
              Ports: {
                '8788/tcp': [{ HostIp: existing.hostIp, HostPort: String(existing.hostPort) }],
              },
            },
          },
        ]),
        stderr: '',
        exitCode: 0,
      };
    }

    if (sub === 'ps') {
      const lines = Array.from(containers.entries()).map(([name, info]) =>
        JSON.stringify({
          ID: info.id,
          Names: name,
          State: info.running ? 'running' : 'exited',
          Status: info.running ? 'Up 1 second' : 'Exited (0) 1 second ago',
        }),
      );
      return { stdout: `${lines.join('\n')}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'rm') {
      const containerName = args[args.length - 1] ?? '';
      containers.delete(containerName);
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    return { stdout: '', stderr: '', exitCode: 0 };
  };

  return { executor, commands, containers };
}

describe('Free Beta Cloud Sandbox (2C/2G · 600 min / 30 days · no paid billing)', () => {
  it('enables 2C/2G 600-minute 30-day cycle, upgrades legacy free accounts, blocks overage charging & code redemption, and resets after 30 days', async () => {
    const MS_PER_DAY = 86_400_000;
    let fakeNow = 1_766_300_000_000;
    const { executor, commands } = createFakeDockerExecutor();

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            cloudSandboxEnabled: true,
            billingEnabled: true,
            paidBillingEnabled: false,
            subscriptionEnforce: true,
            freeCloudSandboxMinutes: 600,
            freeCloudSandboxMachineSize: 's_2c2g',
            freeCloudSandboxCycleDays: 30,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor,
          },
        },
        async ({ server, sqlitePath }) => {
          // 1. Capabilities & public catalog expose free beta only
          const info = await apiJson(server.baseUrl, '/api/v1/server-info');
          expect(info.status).toBe(200);
          expect(info.json.data.capabilities.cloudSandbox).toBe(true);
          expect(info.json.data.capabilities.billing).toBe(true);
          expect(info.json.data.capabilities.paidBilling).toBe(false);
          expect(info.json.data.capabilities.portableBundle).toBe(true);
          expect(info.json.data.capabilities.workspaceSync).toBe(true);

          const plansRes = await apiJson(server.baseUrl, '/api/v1/billing/plans');
          expect(plansRes.status).toBe(200);
          expect(plansRes.json.data.paidBillingEnabled).toBe(false);
          expect(plansRes.json.data.plans).toHaveLength(1);
          expect(plansRes.json.data.plans[0]).toMatchObject({
            id: 'free',
            name: 'Free Beta',
            includedComputeMinutes: 600,
            maxConcurrentSandboxes: 1,
            allowedMachineSizes: ['s_2c2g'],
            defaultMachineSize: 's_2c2g',
            allowCloudSandbox: true,
          });
          expect(plansRes.json.data.machineSizes).toHaveLength(1);
          expect(plansRes.json.data.machineSizes[0]).toMatchObject({
            id: 's_2c2g',
            cpuLimit: '2',
            memoryLimit: '2g',
            minuteMultiplier: 1,
          });

          // 2. New user receives 600-min 2C/2G 30-day cycle & s_2c2g space default
          const reg1 = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'beta1', email: 'beta1@example.com', password: 'password123' },
          });
          expect(reg1.status).toBe(201);
          const token1 = reg1.json.data.accessToken as string;
          const space1 = reg1.json.data.defaultSpace.id as string;
          expect(reg1.json.data.defaultSpace.sandboxMachineSize).toBe('s_2c2g');

          const sub1 = await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: token1 });
          expect(sub1.status).toBe(200);
          expect(sub1.json.data).toMatchObject({
            planId: 'free',
            planName: 'Free Beta',
            includedComputeMinutes: 600,
            usedComputeMinutes: 0,
            remainingComputeMinutes: 600,
            maxConcurrentSandboxes: 1,
            allowedMachineSizes: ['s_2c2g'],
            defaultMachineSize: 's_2c2g',
            allowCloudSandbox: true,
            enforcementEnabled: true,
            paidBillingEnabled: false,
            currentPeriodStartMs: fakeNow,
            currentPeriodEndMs: fakeNow + 30 * MS_PER_DAY,
          });

          // 3. Legacy free user row (0 min, null end) upgrades in-place automatically
          const reg2 = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'legacy_free', email: 'legacy@example.com', password: 'password123' },
          });
          const token2 = reg2.json.data.accessToken as string;
          const user2 = reg2.json.data.user.id as string;
          const rawDb = new Database(sqlitePath);
          rawDb
            .prepare(
              `UPDATE subscriptions SET source = 'default', billing_cycle = 'none', included_compute_minutes = 0, used_compute_minutes = 0, current_period_end_ms = NULL WHERE owner_user_id = ?`,
            )
            .run(user2);
          rawDb.close();

          const sub2 = await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: token2 });
          expect(sub2.status).toBe(200);
          expect(sub2.json.data).toMatchObject({
            planId: 'free',
            includedComputeMinutes: 600,
            remainingComputeMinutes: 600,
            allowCloudSandbox: true,
            defaultMachineSize: 's_2c2g',
          });
          expect(sub2.json.data.currentPeriodEndMs).toBe(fakeNow + 30 * MS_PER_DAY);

          // 4. Paid code redemption is disabled during beta
          const redeemRes = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token: token1,
            body: { code: 'WSL-PRO-TEST-CODE-0001-0002' },
          });
          expect(redeemRes.status).toBe(403);
          expect(redeemRes.json.error.code).toBe('PAID_BILLING_DISABLED');

          // 5. Launch cloud sandbox -> Docker receives 2C/2G flags & concurrency=1 cap enforced
          const start1 = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token: token1,
          });
          expect(start1.status).toBe(200);
          expect(start1.json.data.state).toBe('running');
          const runArgs = commands.find((c) => c[0] === 'run');
          expect(runArgs).toBeDefined();
          expect(runArgs).toContain('--cpus=2');
          expect(runArgs).toContain('--memory=2g');
          expect(runArgs).toContain('--pids-limit=512');
          expect(runArgs).toContain('wisle.machine_size=s_2c2g');

          const space1b = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: token1,
              body: { name: 'Second Space', maxMembers: 1 },
            })
          ).json.data.id as string;
          const start1b = await apiJson(server.baseUrl, `/api/v1/spaces/${space1b}/runtime/start`, {
            method: 'POST',
            token: token1,
          });
          expect(start1b.status).toBe(403);
          expect(start1b.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          // 6. Consume 600 minutes -> container evicted, wallet untouched ($0, active), zero overage
          const driver = server.ctx.services.runtime.getDockerDriver()!;
          fakeNow += 600 * 60_000;
          await driver.tickSandboxes();

          const statusAfter600 = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/status`, {
            token: token1,
          });
          expect(statusAfter600.status).toBe(200);
          expect(statusAfter600.json.data.state).not.toBe('running');

          const subAfter600 = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: token1,
          });
          expect(subAfter600.status).toBe(200);
          expect(subAfter600.json.data.usedComputeMinutes).toBe(600);
          expect(subAfter600.json.data.remainingComputeMinutes).toBe(0);

          const acctAfter600 = await apiJson(server.baseUrl, '/api/v1/billing/account', {
            token: token1,
          });
          expect(acctAfter600.status).toBe(200);
          expect(acctAfter600.json.data.balanceCents).toBe(0);
          expect(acctAfter600.json.data.usedThisPeriodCents).toBe(0);
          expect(acctAfter600.json.data.status).toBe('active');

          const restartExhausted = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/wake`, {
            method: 'POST',
            token: token1,
          });
          expect(restartExhausted.status).toBe(402);
          expect(restartExhausted.json.error.code).toBe('QUOTA_EXCEEDED');

          // Non-sandbox session creation still succeeds
          const sessRes = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/sessions`, {
            method: 'POST',
            token: token1,
            body: { title: 'Local/Remote Session Still Allowed' },
          });
          expect(sessRes.status).toBe(201);

          // 7. Advance clock 30 days -> quota automatically resets to 600 minutes & sandbox starts again
          fakeNow += 30 * MS_PER_DAY;
          const subNextCycle = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: token1,
          });
          expect(subNextCycle.status).toBe(200);
          expect(subNextCycle.json.data.usedComputeMinutes).toBe(0);
          expect(subNextCycle.json.data.remainingComputeMinutes).toBe(600);

          const wakeNextCycle = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/wake`, {
            method: 'POST',
            token: token1,
          });
          expect(wakeNextCycle.status).toBe(200);
          expect(wakeNextCycle.json.data.state).toBe('running');
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });
});
