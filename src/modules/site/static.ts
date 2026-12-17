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
const PORTAL_ENTRY_ROUTES = new Set(['/login', '/register', '/account']);

const PORTAL_SECURITY_HEADERS: Record<string, string> = {
  'x-frame-options': 'DENY',
  'referrer-policy': 'same-origin',
  'x-content-type-options': 'nosniff',
  'cache-control': 'no-cache',
};

function isReservedBackendPath(pathname: string): boolean {
  if (RESERVED_EXACT.has(pathname)) return true;
  return RESERVED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/**
 * Optional static official website hosting (for local dev, self-hosted deployments, and E2E tests).
 * Serves / via index.html, /login /register /account via portal.html (falling back to index.html
 * if portal.html is absent), and /admin via admin.html while never shadowing backend routes.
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
      const res = staticServer.serveFile('admin.html', PORTAL_SECURITY_HEADERS);
      return sendResponse(method, res, 'Admin Console not found');
    }

    const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
    const lowerNormalized = normalized.toLowerCase();
    if (PORTAL_ENTRY_ROUTES.has(lowerNormalized) || lowerNormalized === '/portal.html') {
      const portalRes = staticServer.serveFile('portal.html', PORTAL_SECURITY_HEADERS);
      if (portalRes) {
        return sendResponse(method, portalRes, 'Portal page not found');
      }
      if (PORTAL_ENTRY_ROUTES.has(lowerNormalized)) {
        const fallbackRes = staticServer.serveFile('index.html', PORTAL_SECURITY_HEADERS);
        return sendResponse(method, fallbackRes, 'Site index.html not found');
      }
      return sendResponse(method, null, 'Portal page not found');
    }

    if (normalized === '/') {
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
