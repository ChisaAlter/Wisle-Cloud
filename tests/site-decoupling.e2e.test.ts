import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { withTempCloudServer } from './helpers.js';

describe('Wisle-Cloud site decoupling, default landing page, and hidden-file guards', () => {
  it('serves escaped self-hosted landing page at / without leaking secrets when siteDir is unset', async () => {
    const xssDisplayName = '<script>alert("xss")</script> & Wisle "Private"';
    const jwtSecret = 'unit-test-secret-must-never-appear-in-landing-html-0001';
    const adminApiToken = 'unit-test-admin-token-never-leak-0002';
    const adminEmails = ['secret-ops@example.com'];

    await withTempCloudServer(
      {
        config: {
          serverMode: 'self-hosted',
          serverId: 'srv_landing_check',
          displayName: xssDisplayName,
          jwtSecret,
          adminApiToken,
          adminEmails,
          authMethods: ['password', 'pkce'],
          externalOAuthProviders: [
            {
              id: 'corp-oidc',
              name: 'Corp <SSO>',
              kind: 'oidc',
              clientId: 'cid-123',
              clientSecret: 'super-secret-oauth-client-secret',
              authorizationEndpoint: 'https://idp.example.com/auth',
              tokenEndpoint: 'https://idp.example.com/token',
              userInfoEndpoint: 'https://idp.example.com/userinfo',
            },
          ],
        },
      },
      async ({ server }) => {
        const res = await fetch(`${server.baseUrl}/`);
        expect(res.status).toBe(200);
        expect(res.headers.get('content-type')).toContain('text/html');
        expect(res.headers.get('x-frame-options')).toBe('DENY');
        expect(res.headers.get('cache-control')).toBe('no-store');
        expect(res.headers.get('referrer-policy')).toBe('no-referrer');
        expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");

        const html = await res.text();
        expect(html).not.toContain('<script>');
        expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; Wisle &quot;Private&quot;');
        expect(html).toContain('Corp &lt;SSO&gt;');
        expect(html).toContain('srv_landing_check');
        expect(html).not.toContain(jwtSecret);
        expect(html).not.toContain(adminApiToken);
        expect(html).not.toContain('secret-ops@example.com');
        expect(html).not.toContain('super-secret-oauth-client-secret');
        expect(html).not.toContain('tmpDir');

        const headRes = await fetch(`${server.baseUrl}/`, { method: 'HEAD' });
        expect(headRes.status).toBe(200);
        expect(headRes.headers.get('x-frame-options')).toBe('DENY');
        expect(await headRes.text()).toBe('');

        const healthRes = await fetch(`${server.baseUrl}/healthz`);
        expect(healthRes.status).toBe(200);
        expect(healthRes.headers.get('content-type')).toContain('application/json');

        const apiMissing = await fetch(`${server.baseUrl}/api/v1/nonexistent`);
        expect(apiMissing.status).toBe(404);
        expect(apiMissing.headers.get('content-type')).toContain('application/json');
      },
    );
  });

  it('serves mounted external siteDir and blocks dotfiles/hidden paths in both siteDir and mobileWebDistDir', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-site-guard-'));
    try {
      const siteRoot = join(tmpRoot, 'public');
      const mobileRoot = join(tmpRoot, 'mobile');

      mkdirSync(join(siteRoot, '.git'), { recursive: true });
      mkdirSync(join(siteRoot, '.hidden'), { recursive: true });
      writeFileSync(join(siteRoot, 'index.html'), '<!doctype html><title>ExternalSite</title>', 'utf8');
      writeFileSync(join(siteRoot, 'admin.html'), '<!doctype html><title>ExternalAdmin</title>', 'utf8');
      writeFileSync(join(siteRoot, '.env'), 'SECRET=1', 'utf8');
      writeFileSync(join(siteRoot, '.git', 'config'), '[core]', 'utf8');
      writeFileSync(join(siteRoot, '.hidden', 'secret.txt'), 'HIDDEN', 'utf8');

      mkdirSync(join(mobileRoot, '.git'), { recursive: true });
      writeFileSync(join(mobileRoot, 'index.html'), '<!doctype html><title>MobileOk</title>', 'utf8');
      writeFileSync(join(mobileRoot, '.env'), 'MOBILE_SECRET=1', 'utf8');
      writeFileSync(join(mobileRoot, '.git', 'HEAD'), 'ref: refs/heads/main', 'utf8');

      await withTempCloudServer(
        {
          config: {
            siteDir: siteRoot,
            mobileWebDistDir: mobileRoot,
          },
        },
        async ({ server }) => {
          const home = await fetch(`${server.baseUrl}/`);
          expect(home.status).toBe(200);
          expect(await home.text()).toContain('ExternalSite');

          const admin = await fetch(`${server.baseUrl}/admin`);
          expect(admin.status).toBe(200);
          expect(admin.headers.get('x-frame-options')).toBe('DENY');
          expect(await admin.text()).toContain('ExternalAdmin');

          const mobile = await fetch(`${server.baseUrl}/mobile/`);
          expect(mobile.status).toBe(200);
          expect(await mobile.text()).toContain('MobileOk');

          for (const blockedPath of [
            '/.git/config',
            '/.env',
            '/%2eenv',
            '/.hidden/secret.txt',
            '/mobile/.env',
            '/mobile/.git/HEAD',
          ]) {
            const blocked = await fetch(`${server.baseUrl}${blockedPath}`);
            expect(blocked.status, blockedPath).toBe(404);
          }
        },
      );
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
