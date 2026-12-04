import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, relative, resolve, sep } from 'node:path';

export const MIME_BY_EXT: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
};

export function isUnsafeAssetPath(relPath: string): boolean {
  if (!relPath || relPath.includes('\0') || relPath.includes('\\')) return true;
  if (relPath.endsWith('.test.js') || relPath.includes('.test.js/')) return true;
  for (const segment of relPath.split('/')) {
    if (!segment) continue;
    if (segment === '.' || segment === '..') return true;
    let decoded = segment;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return true;
    }
    if (
      segment.startsWith('.') ||
      decoded.startsWith('.') ||
      decoded.includes('/') ||
      decoded.includes('\\') ||
      decoded.includes('\0')
    ) {
      return true;
    }
  }
  return false;
}

export interface SafeStaticFileServer {
  resolvedRoot: string;
  serveFile(relPath: string, extraHeaders?: Record<string, string>): Response | null;
}

/**
 * Serve files strictly inside a resolved root directory, preventing path traversal
 * and symlink escape while assigning explicit MIME types.
 */
export function createSafeStaticFileServer(rootDir: string): SafeStaticFileServer {
  const resolvedRoot = existsSync(rootDir) ? realpathSync(resolve(rootDir)) : resolve(rootDir);
  const rootWithSep = resolvedRoot.endsWith(sep) ? resolvedRoot : `${resolvedRoot}${sep}`;

  const serveFile = (relPath: string, extraHeaders?: Record<string, string>): Response | null => {
    const cleanRel = relPath.replace(/^\/+/, '');
    if (!cleanRel || isUnsafeAssetPath(cleanRel)) {
      return null;
    }
    const absPath = resolve(resolvedRoot, cleanRel);
    if (!existsSync(absPath)) {
      return null;
    }
    const realFile = realpathSync(absPath);
    if (realFile !== resolvedRoot && !realFile.startsWith(rootWithSep)) {
      return null;
    }
    const realRel = relative(resolvedRoot, realFile).split(sep).join('/');
    if (!realRel || isUnsafeAssetPath(realRel)) {
      return null;
    }
    const st = statSync(realFile);
    if (!st.isFile()) {
      return null;
    }
    const ext = extname(realFile).toLowerCase();
    const contentType = MIME_BY_EXT[ext] ?? 'application/octet-stream';
    const body = readFileSync(realFile);
    return new Response(body, {
      status: 200,
      headers: {
        'content-type': contentType,
        'cache-control': 'no-cache',
        'x-content-type-options': 'nosniff',
        ...extraHeaders,
      },
    });
  };

  return {
    resolvedRoot,
    serveFile,
  };
}
