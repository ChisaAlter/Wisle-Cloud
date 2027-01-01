import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, '..');
const PLUGIN_DIR = join(REPO_ROOT, 'docker', 'wisle-sandbox-plugin');
const WORKFLOW_PATH = join(REPO_ROOT, '.github', 'workflows', 'ci.yml');

const modUrl = (dir: string, file: string) => pathToFileURL(join(dir, file)).href;

const CONTRACT = JSON.parse(readFileSync(join(PLUGIN_DIR, 'rpc-contract.json'), 'utf8'));

const SHA_A = 'sha256:' + 'a'.repeat(64);
const SHA_B = 'sha256:' + 'b'.repeat(64);

type MethodDesc = Record<string, unknown>;

function syntheticControllerSpecs() {
  const specs: Record<string, Record<string, MethodDesc>> = {};
  for (const [group, names] of Object.entries(CONTRACT.required) as Array<[string, string[]]>) {
    specs[group] = {};
    for (const name of names) {
      specs[group][name] = {
        name: name.split('/')[1],
        parameters: [{ name: 'request', source: 'json', codec: { kind: 'object', tag: name } }],
      };
    }
  }
  return specs;
}

async function makeMatchingContract(specs: Record<string, Record<string, MethodDesc>>) {
  const { signature } = await import(modUrl(PLUGIN_DIR, 'rpc-signature.mjs'));
  const contract = JSON.parse(JSON.stringify(CONTRACT));
  contract.wire = {};
  for (const methods of Object.values(specs)) {
    for (const [name, desc] of Object.entries(methods)) {
      contract.wire[name] = [signature(desc)];
    }
  }
  for (const name of Object.keys(CONTRACT.optional)) {
    contract.wire[name] = [...(CONTRACT.wire[name] || [])];
  }
  return contract;
}

const tempDirs: string[] = [];
function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'wisle-contract-unit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('shared RPC contract policy and wire signatures', () => {
  it('declares 14 required methods including session/page and valid wire/fallback entries', async () => {
    const required = Object.values(CONTRACT.required).flat() as string[];
    expect(required).toHaveLength(14);
    expect(new Set(required).size).toBe(14);
    expect(required).toContain('session/page');
    expect(required).toContain('session/create');
    expect(CONTRACT.revision).toBe(1);
    for (const name of [...required, ...Object.keys(CONTRACT.optional)]) {
      expect(Array.isArray(CONTRACT.wire[name])).toBe(true);
      expect(CONTRACT.wire[name].length).toBeGreaterThan(0);
      for (const hash of CONTRACT.wire[name]) expect(hash).toMatch(/^[0-9a-f]{24}$/);
    }
    expect(CONTRACT.optional['session/ensureBlank'].fallback).toBe('session/create');
    for (const entry of Object.values(CONTRACT.optional) as Array<{ feature: string; fallback: string }>) {
      expect(required).toContain(entry.fallback);
      expect(entry.feature.length).toBeGreaterThan(0);
    }
  });

  it('rpc-signature ignores prose metadata but hashes wire structure deterministically', async () => {
    const { signature } = await import(modUrl(PLUGIN_DIR, 'rpc-signature.mjs'));
    const method = {
      name: 'page',
      description: 'original',
      sourceLocation: { file: 'a.ts', line: 1 },
      parameters: [{ name: 'request', source: 'json', codec: { kind: 'object' } }],
    };
    const proseOnly = {
      ...method,
      description: 'edited prose',
      sourceLocation: { file: 'other.ts', line: 999 },
      strictCodec: true,
    };
    expect(signature(proseOnly)).toBe(signature(method));
    const wireChanged = {
      ...method,
      parameters: [{ name: 'request', source: 'json', codec: { kind: 'string' } }],
    };
    expect(signature(wireChanged)).not.toBe(signature(method));
  });
});

describe('verifySandboxRuntime contract and signature enforcement', () => {
  it('verifies all 14 required methods from contract.required once per group', async () => {
    const { verifySandboxRuntime } = await import(modUrl(PLUGIN_DIR, 'verify-runtime.mjs'));
    const specs = syntheticControllerSpecs();
    const contract = await makeMatchingContract(specs);
    const calls: string[] = [];
    const methodsFor = async (group: string) => {
      calls.push(group);
      return specs[group] || {};
    };
    const out = await verifySandboxRuntime(methodsFor, contract);
    expect(out.revision).toBe(contract.revision);
    expect(out.methods.sort()).toEqual(Object.values(contract.required).flat().sort());
    expect(calls.sort()).toEqual(Object.keys(contract.required).sort());
  });

  it('fails closed when session/page is missing or all methods are missing', async () => {
    const { verifySandboxRuntime } = await import(modUrl(PLUGIN_DIR, 'verify-runtime.mjs'));
    const specs = syntheticControllerSpecs();
    const contract = await makeMatchingContract(specs);
    const withoutPage = async (group: string) => {
      const copy = { ...(specs[group] || {}) };
      if (group === 'session') delete copy['session/page'];
      return copy;
    };
    await expect(verifySandboxRuntime(withoutPage, contract)).rejects.toThrow(/session\/page/);
    await expect(verifySandboxRuntime(async () => ({}), contract)).rejects.toThrow(
      /models\/catalog.*session\/create.*workspace\/follow/,
    );
  });

  it('rejects altered wire signatures on required and present optional methods', async () => {
    const { verifySandboxRuntime } = await import(modUrl(PLUGIN_DIR, 'verify-runtime.mjs'));
    const specs = syntheticControllerSpecs();
    const contract = await makeMatchingContract(specs);

    const badPage = async (group: string) => {
      const methods = { ...(specs[group] || {}) };
      if (group === 'session') {
        methods['session/page'] = {
          ...methods['session/page'],
          parameters: [{ name: 'unexpected', source: 'json', codec: { kind: 'string' } }],
        };
      }
      return methods;
    };
    await expect(verifySandboxRuntime(badPage, contract)).rejects.toThrow(
      /signatures not in contract\.wire: session\/page/,
    );

    const badOptional = async (group: string) => {
      const methods = { ...(specs[group] || {}) };
      if (group === 'session') {
        methods['session/ensureBlank'] = {
          name: 'ensureBlank',
          parameters: [{ name: 'request', source: 'json', codec: { kind: 'evil' } }],
        };
      }
      return methods;
    };
    await expect(verifySandboxRuntime(badOptional, contract)).rejects.toThrow(
      /optional RPC signatures not in contract\.wire: session\/ensureBlank/,
    );
  });
});

describe('rpc-manifest.json generation and honest capabilities', () => {
  it('reports ensureBlank/readOpen false for 0.3.0-rc.4-like controllers and matches runtime-probe sessionRpc rule', async () => {
    const { buildRpcManifest, sessionRpcFromManifest, verifyRpcManifestAgainstContract, readRpcHealthInfoSync } =
      await import(modUrl(PLUGIN_DIR, 'rpc-manifest.mjs'));
    const specs = syntheticControllerSpecs();
    const contract = await makeMatchingContract(specs);
    const manifest = buildRpcManifest({
      methodsByController: specs,
      contract,
      dshVersion: '0.3.0-rc.4',
      contractDigest: 'c'.repeat(64),
    });
    expect(manifest.revision).toBe(contract.revision);
    expect(manifest.methods).toHaveLength(14);
    expect(manifest.adapters).toEqual([]);
    expect(manifest.capabilities).toEqual({
      ensureBlank: false,
      readOpen: false,
      sessionReadMode: 'legacyFollow',
    });
    const expectedProbeShape = {
      ...manifest.capabilities,
      ensureBlank: manifest.capabilities.ensureBlank || manifest.adapters.includes('session/ensureBlank'),
    };
    expect(sessionRpcFromManifest(manifest)).toEqual(expectedProbeShape);
    expect(sessionRpcFromManifest(manifest).ensureBlank).toBe(false);
    expect(verifyRpcManifestAgainstContract(manifest, contract)).toEqual(expectedProbeShape);

    const dir = tempDir();
    const file = join(dir, 'rpc-manifest.json');
    writeFileSync(file, JSON.stringify(manifest));
    const health = readRpcHealthInfoSync(file);
    expect(health.sessionRpc).toEqual(expectedProbeShape);
    expect(health.manifestInfo).toEqual({
      revision: contract.revision,
      dshVersion: '0.3.0-rc.4',
      contractSha256: 'c'.repeat(64),
      methodCount: 14,
      adapters: [],
    });

    const missing = readRpcHealthInfoSync(join(dir, 'missing.json'));
    expect(missing.sessionRpc).toEqual({
      ensureBlank: false,
      readOpen: false,
      sessionReadMode: 'legacyFollow',
    });
    expect(missing.manifestInfo).toBeNull();
  });

  it('only marks optional features true when all methods of that feature are present and verified', async () => {
    const { buildRpcManifest, sessionRpcFromManifest } = await import(modUrl(PLUGIN_DIR, 'rpc-manifest.mjs'));
    const specs = syntheticControllerSpecs();
    const contract = await makeMatchingContract(specs);
    const sessionMethods = specs.session;
    if (!sessionMethods) throw new Error('synthetic session group missing');

    sessionMethods['session/readOpen'] = {
      name: 'readOpen',
      parameters: [{ name: 'request', source: 'json', codec: { kind: 'readOpen' } }],
    };
    sessionMethods['session/readPage'] = {
      name: 'readPage',
      parameters: [{ name: 'request', source: 'json', codec: { kind: 'readPage' } }],
    };
    sessionMethods['session/ensureBlank'] = {
      name: 'ensureBlank',
      parameters: [{ name: 'request', source: 'json', codec: { kind: 'ensureBlank' } }],
    };
    contract.wire['session/readOpen'] = [];
    contract.wire['session/readPage'] = [];
    contract.wire['session/ensureBlank'] = [];
    const { signature } = await import(modUrl(PLUGIN_DIR, 'rpc-signature.mjs'));
    for (const name of ['session/readOpen', 'session/readPage', 'session/ensureBlank']) {
      contract.wire[name] = [signature(sessionMethods[name])];
    }

    delete sessionMethods['session/readPage'];
    const partialRead = buildRpcManifest({ methodsByController: specs, contract });
    expect(partialRead.capabilities.readOpen).toBe(false);
    expect(partialRead.capabilities.sessionReadMode).toBe('legacyFollow');
    expect(partialRead.capabilities.ensureBlank).toBe(true);
    expect(sessionRpcFromManifest(partialRead).ensureBlank).toBe(true);

    sessionMethods['session/readPage'] = {
      name: 'readPage',
      parameters: [{ name: 'request', source: 'json', codec: { kind: 'readPage' } }],
    };
    const full = buildRpcManifest({ methodsByController: specs, contract });
    expect(full.capabilities.readOpen).toBe(true);
    expect(full.capabilities.sessionReadMode).toBe('readOpen');

    expect(() =>
      buildRpcManifest({ methodsByController: {}, contract }),
    ).toThrow(/missing required method/);
  });
});

describe('plugin /healthz sessionRpc and manifest info', () => {
  it('serves sessionRpc derived from rpc-manifest.json and conservative fallback without it', async () => {
    const pluginMod = await import(modUrl(PLUGIN_DIR, 'index.mjs'));

    const manifestFile = join(tempDir(), 'rpc-manifest.json');
    const manifestObj = {
      revision: CONTRACT.revision,
      dshVersion: '0.3.0-rc.4',
      contractSha256: 'd'.repeat(64),
      methods: Object.values(CONTRACT.required).flat().sort(),
      adapters: [],
      capabilities: { ensureBlank: false, readOpen: false, sessionReadMode: 'legacyFollow' },
      signatures: {},
    };
    writeFileSync(manifestFile, JSON.stringify(manifestObj));

    async function startWithManifest(path: string) {
      const routes = new Map<string, (req: IncomingMessage, res: ServerResponse) => unknown>();
      const services = new Map<string, unknown>([
        ['tools', { visible: () => new Map() }],
        ['credentials', {}],
        ['sessionController', {}],
        ['workspaceController', {}],
        ['credentialsController', {}],
        ['typertGateway', {}],
      ]);
      const disposers: Array<() => unknown> = [];
      const ctx = {
        webServer: {
          register(entry: { path: string; handler: (req: IncomingMessage, res: ServerResponse) => unknown }) {
            routes.set(entry.path, entry.handler);
            return () => routes.delete(entry.path);
          },
        },
        connection: {
          createPeer: () => ({ dispose() {} }),
          authentication: { register: () => () => {} },
          fetch: { register: () => () => {} },
        },
        get: (key: string) => services.get(key),
        provide: (key: string, val: unknown) => services.set(key, val),
        effect: (fn: () => unknown) => {
          const d = fn();
          if (typeof d === 'function') disposers.push(d as () => unknown);
        },
      };
      const prev = {
        WISLE_VENDOR_DIR: process.env.WISLE_VENDOR_DIR,
        DSH_HOME: process.env.DSH_HOME,
        WISLE_SPACE_ID: process.env.WISLE_SPACE_ID,
      };
      process.env.WISLE_VENDOR_DIR = join(REPO_ROOT, 'docker', 'vendor');
      process.env.DSH_HOME = tempDir();
      process.env.WISLE_SPACE_ID = 'spc_rpc_unit';
      try {
        await pluginMod.apply(ctx, {
          rpcManifestPath: path,
          defineTool: (d: unknown) => d,
          importLlmModule: async () => ({ LlmError: class FakeLlmError extends Error {} }),
        });
      } finally {
        for (const [k, v] of Object.entries(prev)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }
      const server = createServer((req, res) => {
        const handler = routes.get(new URL(req.url || '/', 'http://127.0.0.1').pathname);
        if (!handler) {
          res.writeHead(404);
          res.end();
          return;
        }
        void Promise.resolve(handler(req, res)).catch((err) => {
          res.writeHead(500);
          res.end(String(err));
        });
      });
      await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
      const port = (server.address() as AddressInfo).port;
      return {
        async getHealth() {
          const r = await fetch(`http://127.0.0.1:${port}/healthz`);
          return { status: r.status, body: (await r.json()) as Record<string, unknown> };
        },
        async close() {
          await new Promise<void>((r) => server.close(() => r()));
          for (const d of disposers) await d();
        },
      };
    }

    const withManifest = await startWithManifest(manifestFile);
    try {
      const { status, body } = await withManifest.getHealth();
      expect(status).toBe(200);
      expect(body.ok).toBe(true);
      expect(body.sessionRpc).toEqual({
        ensureBlank: false,
        readOpen: false,
        sessionReadMode: 'legacyFollow',
      });
      expect(body.rpcManifest).toEqual({
        revision: CONTRACT.revision,
        dshVersion: '0.3.0-rc.4',
        contractSha256: 'd'.repeat(64),
        methodCount: 14,
        adapters: [],
      });
    } finally {
      await withManifest.close();
    }

    const withoutManifest = await startWithManifest(join(tempDir(), 'absent.json'));
    try {
      const { body } = await withoutManifest.getHealth();
      expect(body.sessionRpc).toEqual({
        ensureBlank: false,
        readOpen: false,
        sessionReadMode: 'legacyFollow',
      });
      expect(body.rpcManifest).toBeNull();
    } finally {
      await withoutManifest.close();
    }
  });
});

type SpawnResult = { status: number; stdout?: string; stderr?: string; error?: Error };

function createFakeDocker(opts: {
  buildStatus?: number;
  probeStatus?: number;
  pushStatus?: number;
  mutateTagAfterProbe?: boolean;
  containerImageMismatch?: boolean;
  invalidImageId?: boolean;
} = {}) {
  const calls: string[][] = [];
  let probeRan = false;
  let cleanedUp = false;
  let containerImage = SHA_A;
  const containerCid = 'cid_probe_unit';
  const spawnSyncImpl = (_bin: string, args: string[]): SpawnResult => {
    calls.push(args);
    if (args[0] === 'build') {
      if (args.includes('--push')) return { status: 99, stderr: 'docker build --push is forbidden' };
      return { status: opts.buildStatus ?? 0 };
    }
    if (args[0] === 'image' && args[1] === 'inspect') {
      if (opts.invalidImageId) return { status: 0, stdout: 'not-an-image-id\n' };
      if (opts.mutateTagAfterProbe && probeRan && args.at(-1) !== SHA_A) {
        return { status: 0, stdout: SHA_B + '\n' };
      }
      return { status: 0, stdout: SHA_A + '\n' };
    }
    if (args[0] === 'run') {
      expect(args.at(-1)).toBe(SHA_A);
      expect(args).toContain('--network');
      expect(args).toContain('none');
      expect(args).toContain('--pull=never');
      containerImage = args.at(-1) || SHA_A;
      return { status: 0, stdout: containerCid + '\n' };
    }
    if (args[0] === 'container' && args[1] === 'inspect') {
      return { status: 0, stdout: (opts.containerImageMismatch ? SHA_B : containerImage) + '\n' };
    }
    if (args[0] === 'exec') {
      probeRan = true;
      return { status: opts.probeStatus ?? 0 };
    }
    if (args[0] === 'rm') {
      cleanedUp = true;
      return { status: 0 };
    }
    if (args[0] === 'push') {
      return { status: opts.pushStatus ?? 0 };
    }
    return { status: 1, stderr: `unexpected docker args: ${args.join(' ')}` };
  };
  return {
    calls,
    spawnSyncImpl: spawnSyncImpl as unknown as typeof import('node:child_process').spawnSync,
    wasPushed: () => calls.some((c) => c[0] === 'push'),
    wasCleanedUp: () => cleanedUp,
    wasProbeRun: () => calls.some((c) => c[0] === 'run'),
  };
}

describe('build-sandbox-image.mjs local-first and verified --push flow', () => {
  it('keeps Dockerfile checks compatible and adds contract/manifest static checks', async () => {
    const buildMod = await import(modUrl(REPO_ROOT, 'scripts/build-sandbox-image.mjs'));
    const local = buildMod.buildDockerImagePlan(['--dry-run', '--tag', 'local/test:1'], REPO_ROOT);
    expect(local.checks).toEqual({
      nodeRuntime: true,
      gitInstalled: true,
      harnessInstalled: true,
      runtimeMethodsVerified: true,
      sandboxPluginPresent: true,
      nonRootUser: true,
      isolatedHomeEnv: true,
      entrypointPresent: true,
    });
    expect(Object.keys(local.securityChecks)).toHaveLength(13);
    for (const v of Object.values(local.contractChecks)) expect(v).toBe(true);
    expect(local.args).not.toContain('--push');
    expect(local.push).toBe(false);
    expect(local.pushArgs).toBeNull();

    const pushPlan = buildMod.buildDockerImagePlan(['--dry-run', '--push', '--tag', 'ghcr.io/acme/sbx:v1'], REPO_ROOT);
    expect(pushPlan.args).not.toContain('--push');
    expect(pushPlan.push).toBe(true);
    expect(pushPlan.pushArgs).toEqual(['push', 'ghcr.io/acme/sbx:v1']);
  });

  it('never runs docker on --dry-run and never pushes on default local build', async () => {
    const buildMod = await import(modUrl(REPO_ROOT, 'scripts/build-sandbox-image.mjs'));
    const fake = createFakeDocker();
    const dry = buildMod.runBuildSandboxImage(['--dry-run', '--push'], REPO_ROOT, { spawnSyncImpl: fake.spawnSyncImpl });
    expect(dry.status).toBe(0);
    expect(dry.pushed).toBe(false);
    expect(fake.calls).toHaveLength(0);

    const local = buildMod.runBuildSandboxImage(['--tag', 'wisle-sandbox-local:test'], REPO_ROOT, {
      spawnSyncImpl: fake.spawnSyncImpl,
    });
    expect(local.status).toBe(0);
    expect(local.pushed).toBe(false);
    expect(fake.wasPushed()).toBe(false);
    expect(fake.wasProbeRun()).toBe(false);
  });

  it('builds locally, verifies container and tag/image ID consistency, cleans up, then pushes last', async () => {
    const buildMod = await import(modUrl(REPO_ROOT, 'scripts/build-sandbox-image.mjs'));
    const fake = createFakeDocker();
    const tag = 'registry.example.invalid/sandbox:1.0';
    const out = buildMod.runBuildSandboxImage(['--push', '--tag', tag], REPO_ROOT, {
      spawnSyncImpl: fake.spawnSyncImpl,
    });
    expect(out.status).toBe(0);
    expect(out.pushed).toBe(true);
    expect(out.imageId).toBe(SHA_A);

    const ops = fake.calls.map((c) => c.slice(0, 2).join(' '));
    const buildIdx = fake.calls.findIndex((c) => c[0] === 'build');
    const runIdx = fake.calls.findIndex((c) => c[0] === 'run');
    const execIdx = fake.calls.findIndex((c) => c[0] === 'exec');
    const rmIdx = fake.calls.findIndex((c) => c[0] === 'rm');
    const pushIdx = fake.calls.findIndex((c) => c[0] === 'push');
    expect(buildIdx).toBeGreaterThanOrEqual(0);
    expect(runIdx).toBeGreaterThan(buildIdx);
    expect(execIdx).toBeGreaterThan(runIdx);
    expect(rmIdx).toBeGreaterThan(execIdx);
    expect(pushIdx).toBe(fake.calls.length - 1);
    expect(fake.calls[pushIdx]).toEqual(['push', tag]);
    // Tag re-verified after probe and before push.
    const lastInspectIdx = fake.calls.map((c, i) => (c[0] === 'image' ? i : -1)).filter((i) => i >= 0).at(-1)!;
    expect(lastInspectIdx).toBeGreaterThan(rmIdx);
    expect(lastInspectIdx).toBeLessThan(pushIdx);
    expect(fake.calls.filter((c) => c[0] === 'push')).toHaveLength(1);
    expect(ops.length).toBeGreaterThan(0);
  });

  it('refuses to push when build fails, probe fails, container image mismatches, or tag mutates', async () => {
    const buildMod = await import(modUrl(REPO_ROOT, 'scripts/build-sandbox-image.mjs'));

    const buildFail = createFakeDocker({ buildStatus: 2 });
    const r1 = buildMod.runBuildSandboxImage(['--push'], REPO_ROOT, { spawnSyncImpl: buildFail.spawnSyncImpl });
    expect(r1.status).toBe(2);
    expect(r1.pushed).toBe(false);
    expect(buildFail.wasPushed()).toBe(false);
    expect(buildFail.wasProbeRun()).toBe(false);

    const probeFail = createFakeDocker({ probeStatus: 1 });
    const r2 = buildMod.runBuildSandboxImage(['--push'], REPO_ROOT, { spawnSyncImpl: probeFail.spawnSyncImpl });
    expect(r2.status).toBe(1);
    expect(r2.pushed).toBe(false);
    expect(probeFail.wasPushed()).toBe(false);
    expect(probeFail.wasCleanedUp()).toBe(true);

    const containerMismatch = createFakeDocker({ containerImageMismatch: true });
    const r3 = buildMod.runBuildSandboxImage(['--push'], REPO_ROOT, { spawnSyncImpl: containerMismatch.spawnSyncImpl });
    expect(r3.status).toBe(1);
    expect(r3.pushed).toBe(false);
    expect(containerMismatch.wasPushed()).toBe(false);
    expect(containerMismatch.calls.some((c) => c[0] === 'exec')).toBe(false);
    expect(containerMismatch.wasCleanedUp()).toBe(true);

    const tagMutated = createFakeDocker({ mutateTagAfterProbe: true });
    const r4 = buildMod.runBuildSandboxImage(['--push'], REPO_ROOT, { spawnSyncImpl: tagMutated.spawnSyncImpl });
    expect(r4.status).toBe(1);
    expect(r4.stage).toBe('tag-image-id-mismatch');
    expect(r4.pushed).toBe(false);
    expect(tagMutated.wasPushed()).toBe(false);
    expect(tagMutated.wasCleanedUp()).toBe(true);

    const invalidId = createFakeDocker({ invalidImageId: true });
    const r5 = buildMod.runBuildSandboxImage(['--push'], REPO_ROOT, { spawnSyncImpl: invalidId.spawnSyncImpl });
    expect(r5.status).toBe(1);
    expect(r5.stage).toBe('image-inspect');
    expect(r5.pushed).toBe(false);
    expect(invalidId.wasPushed()).toBe(false);
  });

  it('runSandboxImageProbe rejects unpinned tags and never pushes', async () => {
    const { runSandboxImageProbe } = await import(modUrl(REPO_ROOT, 'scripts/sandbox-image-probe.mjs'));
    const fake = createFakeDocker();
    const out = runSandboxImageProbe(
      { imageId: 'ghcr.io/acme/sbx:latest' },
      { spawnSyncImpl: fake.spawnSyncImpl },
    );
    expect(out.ok).toBe(false);
    expect(out.stage).toBe('image-id');
    expect(fake.calls).toHaveLength(0);
  });
});

describe('read-only GitHub Actions CI workflow', () => {
  it('triggers on pull_request and push to main with contents: read only and no publish/deploy side effects', () => {
    const text = readFileSync(WORKFLOW_PATH, 'utf8');
    expect(text).toMatch(/^'on':\n  pull_request:\n  push:\n    branches:\n      - main/m);
    const permBlocks = text.match(/permissions:\s*\n\s+contents: read/g) || [];
    expect(permBlocks.length).toBe(3);
    expect(text).not.toMatch(/\bwrite\b/);
    expect(text).not.toContain('pull_request_target');
    expect(text).not.toContain('workflow_dispatch');
    expect(text).not.toContain('repository_dispatch');
    expect(text).not.toContain('secrets.');
    expect(text).not.toContain('vars.');
    expect(text).not.toContain('packages:');
    expect(text).not.toContain('--push');
    expect(text).not.toContain('docker push');
    expect(text).not.toMatch(/login-action|docker login|\bssh\b|rsync|systemctl|deploy:/i);
    const checkoutCount = (text.match(/uses: actions\/checkout@v4/g) || []).length;
    const persistCount = (text.match(/persist-credentials: false/g) || []).length;
    expect(checkoutCount).toBeGreaterThan(0);
    expect(persistCount).toBe(checkoutCount);
    for (const step of [
      'npm run typecheck',
      'npm run build',
      'npm test',
      'node scripts/build-sandbox-image.mjs --dry-run',
      'node scripts/check-sandbox-contract.mjs',
      'node scripts/build-sandbox-image.mjs --tag wisle-sandbox-ci:local',
      'node scripts/sandbox-image-probe.mjs wisle-sandbox-ci:local',
    ]) {
      expect(text).toContain(step);
    }
  });
});
