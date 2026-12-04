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

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const running = await startWisleCloudServer();
  console.log(`Wisle-Cloud listening on ${running.baseUrl} (mode=${running.ctx.config.serverMode})`);

  const shutdown = async () => {
    await running.close();
    process.exit(0);
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}
