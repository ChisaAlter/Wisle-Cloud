import { Hono } from 'hono';
import type { AppEnv } from '../../shared/http.js';
import { createSafeStaticFileServer, isUnsafeAssetPath } from '../../shared/static-assets.js';

/**
 * Serve static `mobile/web` SPA assets at `/mobile/` with strict root containment
 * and exclusion of test files.
 */
export function createMobileStaticRoutes(rootDir: string): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const staticServer = createSafeStaticFileServer(rootDir);

  router.get('/mobile', (c) => c.redirect('/mobile/', 301));

  router.get('/mobile/', () => {
    const res = staticServer.serveFile('index.html');
    return res ?? new Response('Mobile Web SPA index.html not found', { status: 404 });
  });

  router.get('/mobile/*', (c) => {
    const reqUrl = new URL(c.req.url);
    const rawPath = reqUrl.pathname;
    if (rawPath.includes('\\') || rawPath.includes('\0')) {
      return new Response('Forbidden', { status: 400 });
    }
    const rel = rawPath.startsWith('/mobile/') ? rawPath.slice('/mobile/'.length) : '';
    if (!rel) {
      const indexRes = staticServer.serveFile('index.html');
      return indexRes ?? new Response('Not found', { status: 404 });
    }
    if (isUnsafeAssetPath(rel)) {
      return new Response('Not found', { status: 404 });
    }
    const res = staticServer.serveFile(rel);
    return res ?? new Response('Not found', { status: 404 });
  });

  return router;
}
