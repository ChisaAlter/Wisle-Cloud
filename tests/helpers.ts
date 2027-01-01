import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import WebSocket from 'ws';
import type { CreateAppOptions } from '../src/app.js';
import { startWisleCloudServer, type RunningWisleCloudServer } from '../src/server.js';

export interface TestHarness {
  server: RunningWisleCloudServer;
  tmpDir: string;
  sqlitePath: string;
  cleanup(): Promise<void>;
}

export async function withTempCloudServer(
  options: CreateAppOptions = {},
  fn: (harness: TestHarness) => Promise<void>,
): Promise<void> {
  const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-cloud-test-'));
  const sqlitePath = join(tmpDir, 'wisle-test.sqlite');
  const server = await startWisleCloudServer({
    ...options,
    config: {
      host: '127.0.0.1',
      port: 0,
      sqlitePath,
      runnerWorkspaceRoot: join(tmpDir, 'spaces'),
      jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
      credentialsMasterKey: Buffer.alloc(32, 0x42),
      ...options.config,
    },
  });

  const harness: TestHarness = {
    server,
    tmpDir,
    sqlitePath,
    async cleanup() {
      await server.close();
      rmSync(tmpDir, { recursive: true, force: true });
    },
  };

  try {
    await fn(harness);
  } finally {
    await harness.cleanup();
  }
}

export function createPkcePair() {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
  return { codeVerifier, codeChallenge };
}

export async function apiJson<T = any>(
  baseUrl: string,
  path: string,
  init: {
    method?: string;
    token?: string;
    body?: unknown;
    headers?: Record<string, string>;
  } = {},
): Promise<{ status: number; json: { ok: boolean; data?: T; error?: any; requestId: string } }> {
  const headers: Record<string, string> = {
    ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
    ...(init.token ? { authorization: `Bearer ${init.token}` } : {}),
    ...init.headers,
  };
  const res = await fetch(`${baseUrl}${path}`, {
    method: init.method ?? 'GET',
    headers,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
  const json = (await res.json()) as { ok: boolean; data?: T; error?: any; requestId: string };
  return { status: res.status, json };
}

export function waitForWsOpen(ws: WebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.OPEN) {
      resolve();
      return;
    }
    const onOpen = () => {
      cleanup();
      resolve();
    };
    const onErr = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      ws.off('open', onOpen);
      ws.off('error', onErr);
    };
    ws.once('open', onOpen);
    ws.once('error', onErr);
  });
}

export function nextWsJson<T = any>(ws: WebSocket, predicate?: (msg: any) => boolean): Promise<T> {
  return new Promise((resolve, reject) => {
    const onMessage = (raw: WebSocket.RawData) => {
      const msg = JSON.parse(raw.toString('utf8'));
      if (!predicate || predicate(msg)) {
        cleanup();
        resolve(msg as T);
      }
    };
    const onClose = (code: number, reason: Buffer) => {
      cleanup();
      reject(new Error(`WebSocket closed (${code}: ${reason.toString('utf8')})`));
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      ws.off('message', onMessage);
      ws.off('close', onClose);
      ws.off('error', onError);
    };
    ws.on('message', onMessage);
    ws.once('close', onClose);
    ws.once('error', onError);
  });
}

export function waitForWsClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise((resolve) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 1005, reason: '' });
      return;
    }
    ws.once('close', (code, reason) => {
      resolve({ code, reason: reason.toString('utf8') });
    });
  });
}

// Mirror the independent initial frames sent by the native runner.
// Tests can hold the control stream open without using timers.
export function serveMuxBaselines(ws: WebSocket, onControl = (publish: () => void) => publish()) {
  ws.on('message', raw => {
    const { type, streamId, endpoint } = JSON.parse(raw.toString('utf8'));
    if (type !== 'open') return;
    const publish = (value: unknown) => ws.send(JSON.stringify({ type: 'item', streamId, value }));
    if (endpoint === '$events') publish({ type: 'ready', clientId: 'test', host: { home: '/test' } });
    if (endpoint === 'workspace/follow') publish({ type: 'baseline', value: { items: [] } });
    if (endpoint === 'session/control') {
      onControl(() => publish({ type: 'baseline', value: { projections: [] } }));
    }
  });
}
