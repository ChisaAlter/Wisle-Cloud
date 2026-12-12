import { createConnection } from 'node:net';
import { PassThrough } from 'node:stream';
import type { IncomingMessage } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { waitForWsClose, waitForWsOpen, withTempCloudServer } from './helpers.js';

function sendRawUpgradeRequest(baseUrl: string, requestTarget: string): Promise<string> {
  const parsed = new URL(baseUrl);
  const host = parsed.hostname;
  const port = Number(parsed.port);

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const socket = createConnection({ host, port }, () => {
      const rawRequest = [
        `GET ${requestTarget} HTTP/1.1`,
        `Host: ${host}:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
        'Sec-WebSocket-Version: 13',
        '',
        '',
      ].join('\r\n');
      socket.write(rawRequest);
    });

    socket.on('data', (chunk: Buffer | string) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    socket.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    socket.on('close', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    socket.on('error', (err) => {
      if (chunks.length > 0) {
        resolve(Buffer.concat(chunks).toString('utf8'));
      } else {
        reject(err);
      }
    });
  });
}

describe('WebSocket Upgrade Error Handling E2E', () => {
  it('returns 400 for malformed percent-encoding and malformed URLs, 404 for unknown paths, and keeps serving valid upgrades', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      // 1. Unauthenticated malformed percent-encoding in spaceId -> 400 Bad Request (must not crash server)
      const malformedDecodeResp = await sendRawUpgradeRequest(
        server.baseUrl,
        '/spaces/%E0%A4%A/api/remote.mux',
      );
      expect(malformedDecodeResp).toContain('HTTP/1.1 400 Bad Request');

      // 2. Malformed URL request-target that fails WHATWG URL parsing -> 400 Bad Request
      const malformedUrlResp = await sendRawUpgradeRequest(server.baseUrl, '//:invalid');
      expect(malformedUrlResp).toContain('HTTP/1.1 400 Bad Request');

      // 3. Unknown WebSocket path -> still returns 404 Not Found
      const notFoundResp = await sendRawUpgradeRequest(server.baseUrl, '/unknown/ws/path');
      expect(notFoundResp).toContain('HTTP/1.1 404 Not Found');

      // 4. Valid percent-encoded spaceId is decoded normally and handed off to spaceMuxWss
      //    (unauthenticated request upgrades with 101 and is then closed by spaceWsProxy with 4001)
      const encodedSpaceWs = new WebSocket(
        `${server.wsBaseUrl}/spaces/spc%20valid/api/remote.mux`,
        ['wisle.v1'],
      );
      const encodedClosePromise = waitForWsClose(encodedSpaceWs);
      await waitForWsOpen(encodedSpaceWs);
      const encodedClosed = await encodedClosePromise;
      expect(encodedClosed.code).toBe(4001);

      // 5. After malformed requests, normal /api/v1/devices/tunnel WebSocket still connects cleanly
      const deviceWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      await waitForWsOpen(deviceWs);
      deviceWs.close();
      await waitForWsClose(deviceWs);
    });
  });

  it('safely handles already-destroyed sockets and unexpected synchronous errors in upgrade listener', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      // Already-destroyed socket should not throw ERR_STREAM_DESTROYED
      const destroyedSocket = new PassThrough();
      destroyedSocket.destroy();
      const syntheticReq = { url: '/spaces/%E0%A4%A/api/remote.mux' } as IncomingMessage;
      expect(() => {
        server.httpServer.emit('upgrade', syntheticReq, destroyedSocket, Buffer.alloc(0));
      }).not.toThrow();

      // Unexpected synchronous exception in upgrade handler -> 500 Internal Server Error without crashing
      const errorSocket = new PassThrough();
      const chunks: Buffer[] = [];
      errorSocket.on('data', (chunk: Buffer) => chunks.push(chunk));
      const throwingReq = {} as IncomingMessage;
      let accessCount = 0;
      Object.defineProperty(throwingReq, 'url', {
        get() {
          accessCount += 1;
          if (accessCount === 1) {
            // Return a valid-looking value only if needed; here throw inside outer try
            // Actually throwing on first access happens inside inner try (400),
            // so to trigger outer catch we test a getter that throws on headers or pathname.
            return '/api/v1/devices/tunnel';
          }
          return '/api/v1/devices/tunnel';
        },
      });
      Object.defineProperty(throwingReq, 'headers', {
        get() {
          throw new Error('simulated synchronous upgrade failure');
        },
      });

      const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      try {
        expect(() => {
          server.httpServer.emit('upgrade', throwingReq, errorSocket, Buffer.alloc(0));
        }).not.toThrow();

        expect(Buffer.concat(chunks).toString('utf8')).toContain(
          'HTTP/1.1 500 Internal Server Error',
        );
        expect(errorSocket.destroyed).toBe(true);
        expect(consoleErrorSpy).toHaveBeenCalledTimes(1);
        const logged = JSON.parse(String(consoleErrorSpy.mock.calls[0]?.[0]));
        expect(logged.event).toBe('ws_upgrade_error');
        expect(logged.error?.message).toBe('simulated synchronous upgrade failure');
      } finally {
        consoleErrorSpy.mockRestore();
      }
    });
  });
});
