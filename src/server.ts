import { existsSync, realpathSync } from 'node:fs';
import type { Server as HttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { pathToFileURL } from 'node:url';
import { serve } from '@hono/node-server';
import {
  createWisleCloudAppAsync,
  type CreateAppOptions,
  type WisleCloudAppContext,
} from './app.js';

export interface RunningWisleCloudServer {
  ctx: WisleCloudAppContext;
  httpServer: HttpServer;
  baseUrl: string;
  wsBaseUrl: string;
  close(): Promise<void>;
}

export async function startWisleCloudServer(
  options: CreateAppOptions = {},
): Promise<RunningWisleCloudServer> {
  const ctx = await createWisleCloudAppAsync(options);

  let httpServer!: HttpServer;
  await new Promise<void>((resolve, reject) => {
    const server = serve(
      {
        fetch: ctx.app.fetch,
        hostname: ctx.config.host,
        port: ctx.config.port,
      },
      () => {
        resolve();
      },
    ) as unknown as HttpServer;

    httpServer = server;
    server.once('error', reject);
  });

  const wsHandle = ctx.attachWebSockets(httpServer);
  const address = httpServer.address() as AddressInfo;
  const host = address.address === '::' ? '127.0.0.1' : address.address;
  const baseUrl = `http://${host}:${address.port}`;
  const wsBaseUrl = `ws://${host}:${address.port}`;

  return {
    ctx,
    httpServer,
    baseUrl,
    wsBaseUrl,
    async close() {
      await wsHandle.close();
      await new Promise<void>((resolve, reject) => {
        httpServer.close((err) => {
          if (err) reject(err);
          else resolve();
        });
      });
      await ctx.close();
    },
  };
}

// On older Node 22 releases the ESM loader can canonicalize the module URL
// while argv still names a symlink, for example a deployment's current release.
const entry = process.argv[1];
const isEntrypoint = import.meta.main ?? (
  typeof entry === 'string' && (
    import.meta.url === pathToFileURL(entry).href ||
    (existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href)
  )
);

if (isEntrypoint) {
  const running = await startWisleCloudServer();
  console.log(`Wisle-Cloud listening on ${running.baseUrl} (mode=${running.ctx.config.serverMode})`);

  const SHUTDOWN_TIMEOUT_MS = 10_000;
  let shuttingDown = false;

  const formatFatalError = (err: unknown) =>
    err instanceof Error ? { name: err.name, message: err.message, stack: err.stack } : String(err);

  const shutdown = async (exitCode: number, reason: string) => {
    if (shuttingDown) return;
    shuttingDown = true;

    const timer = setTimeout(() => {
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'shutdown_timeout',
          reason,
          timeoutMs: SHUTDOWN_TIMEOUT_MS,
        }),
      );
      process.exit(exitCode || 1);
    }, SHUTDOWN_TIMEOUT_MS);
    timer.unref();

    let finalExitCode = exitCode;
    try {
      await running.close();
    } catch (closeErr) {
      finalExitCode = exitCode || 1;
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'shutdown_error',
          reason,
          error: formatFatalError(closeErr),
        }),
      );
    } finally {
      clearTimeout(timer);
    }
    process.exit(finalExitCode);
  };

  process.once('SIGINT', () => {
    void shutdown(0, 'SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown(0, 'SIGTERM');
  });
  process.on('uncaughtException', (err) => {
    console.error(
      JSON.stringify({
        level: 'error',
        event: 'uncaught_exception',
        error: formatFatalError(err),
      }),
    );
    void shutdown(1, 'uncaughtException');
  });
  process.on('unhandledRejection', (reason) => {
    console.error(
      JSON.stringify({
        level: 'error',
        event: 'unhandled_rejection',
        error: formatFatalError(reason),
      }),
    );
    void shutdown(1, 'unhandledRejection');
  });
}
