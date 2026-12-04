import { existsSync } from 'node:fs';
import { Hono } from 'hono';
import type { WisleCloudConfig } from '../../config.js';
import type { AppEnv } from '../../shared/http.js';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderDefaultLandingHtml(config: WisleCloudConfig, hasMobileSpa: boolean): string {
  const providerNames = config.externalOAuthProviders.map((provider) => provider.name);
  const authSummaryParts = [...config.authMethods, ...providerNames];
  const authSummary = authSummaryParts.length > 0 ? authSummaryParts.join(', ') : 'none';
  const mobileLink = hasMobileSpa
    ? `<a class="btn" href="/mobile/">打开 Mobile Web</a>`
    : '';

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(config.displayName)} — Wisle-Cloud</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #0e1116;
      --surface: #161b22;
      --border: #2b323d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #3b82f6;
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f6f8fa;
        --surface: #ffffff;
        --border: #d0d7de;
        --text: #1f2328;
        --muted: #656d76;
        --accent: #2563eb;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    .card {
      width: 100%;
      max-width: 560px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px;
    }
    h1 {
      margin: 0 0 8px;
      font-size: 22px;
      font-weight: 600;
    }
    .lead {
      margin: 0 0 20px;
      color: var(--muted);
      font-size: 14px;
    }
    dl {
      margin: 0 0 20px;
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 8px 12px;
      font-size: 14px;
      padding: 14px 16px;
      border-radius: 8px;
      border: 1px solid var(--border);
    }
    dt { color: var(--muted); }
    dd {
      margin: 0;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      word-break: break-word;
    }
    .guide {
      margin: 0 0 20px;
      font-size: 14px;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
    }
    .btn {
      display: inline-block;
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      color: var(--text);
      text-decoration: none;
      font-size: 13px;
    }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(config.displayName)}</h1>
    <p class="lead">Wisle-Cloud 自建控制面正在运行。</p>
    <dl>
      <dt>运行模式</dt>
      <dd>${escapeHtml(config.serverMode)}</dd>
      <dt>Server ID</dt>
      <dd>${escapeHtml(config.serverId)}</dd>
      <dt>协议版本</dt>
      <dd>${escapeHtml(config.protocolVersion)}</dd>
      <dt>已启用登录</dt>
      <dd>${escapeHtml(authSummary)}</dd>
    </dl>
    <p class="guide">在 Wisle 桌面端或移动端的「私有服务器」设置中填入当前服务地址，即可通过 OAuth PKCE 或账号密码完成连接。</p>
    <nav class="actions" aria-label="Instance endpoints">
      <a class="btn btn-primary" href="/api/v1/server-info">服务器元信息</a>
      <a class="btn" href="/healthz">健康检查</a>
      ${mobileLink}
    </nav>
  </main>
</body>
</html>`;
}

/**
 * Minimal self-hosted landing page at / when no external WISLE_SITE_DIR is configured.
 * Uses zero external CDN assets and exposes no secrets, admin lists, or local filesystem paths.
 */
export function createDefaultLandingRoutes(config: WisleCloudConfig): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.on(['GET', 'HEAD'], '/', (c) => {
    const hasMobileSpa = Boolean(config.mobileWebDistDir && existsSync(config.mobileWebDistDir));
    const headers: Record<string, string> = {
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'cache-control': 'no-store',
    };
    if (c.req.method === 'HEAD') {
      return new Response(null, { status: 200, headers });
    }
    return new Response(renderDefaultLandingHtml(config, hasMobileSpa), { status: 200, headers });
  });

  return router;
}
