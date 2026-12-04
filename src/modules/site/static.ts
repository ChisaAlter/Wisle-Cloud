import { Hono } from 'hono';
import type { AppEnv } from '../../shared/http.js';
import { createSafeStaticFileServer, isUnsafeAssetPath } from '../../shared/static-assets.js';

const RESERVED_PREFIXES = [
  '/api/',
  '/spaces/',
  '/mobile/',
  '/auth/authorize',
  '/healthz',
  '/readyz',
  '/metrics',
  '/.well-known/',
  '/oidc/',
];

const RESERVED_EXACT = new Set(['/api', '/spaces', '/mobile', '/oidc']);
const SPA_ENTRY_ROUTES = new Set(['/', '/login', '/register', '/account']);

function isReservedBackendPath(pathname: string): boolean {
  if (RESERVED_EXACT.has(pathname)) return true;
  return RESERVED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/**
 * Optional static official website hosting (for local dev, self-hosted deployments, and E2E tests).
 * Serves /, /login, /register, /account via index.html and /admin via admin.html while never
 * shadowing backend API/auth/space/mobile routes.
 */
export function createSiteStaticRoutes(siteDir: string): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const staticServer = createSafeStaticFileServer(siteDir);

  const sendResponse = (method: string, res: Response | null, fallbackText: string): Response => {
    if (!res) {
      return new Response(method === 'HEAD' ? null : fallbackText, { status: 404 });
    }
    if (method === 'HEAD') {
      return new Response(null, { status: res.status, headers: res.headers });
    }
    return res;
  };

  router.on(['GET', 'HEAD'], '*', async (c, next) => {
    const method = c.req.method;
    const pathname = new URL(c.req.url).pathname;
    if (pathname.includes('\\') || pathname.includes('\0')) {
      return new Response(method === 'HEAD' ? null : 'Bad Request', { status: 400 });
    }
    if (isReservedBackendPath(pathname)) {
      await next();
      return;
    }

    const lowerPath = pathname.toLowerCase();
    if (lowerPath === '/admin' || lowerPath === '/admin/' || lowerPath === '/admin.html') {
      const res = staticServer.serveFile('admin.html', {
        'x-frame-options': 'DENY',
        'referrer-policy': 'same-origin',
      });
      return sendResponse(method, res, 'Admin Console not found');
    }

    const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
    if (SPA_ENTRY_ROUTES.has(normalized)) {
      const res = staticServer.serveFile('index.html');
      return sendResponse(method, res, 'Site index.html not found');
    }

    const rel = pathname.replace(/^\/+/, '');
    if (!rel || isUnsafeAssetPath(rel)) {
      return new Response(method === 'HEAD' ? null : 'Not found', { status: 404 });
    }
    const res = staticServer.serveFile(rel);
    return sendResponse(method, res, 'Not found');
  });

  return router;
}
