import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import { apiJson, withTempCloudServer } from './helpers.js';

const TINY_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64',
);
const TINY_JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
const TINY_WEBP = Buffer.concat([
  Buffer.from('RIFF', 'ascii'),
  Buffer.from([0x18, 0x00, 0x00, 0x00]),
  Buffer.from('WEBP', 'ascii'),
  Buffer.from('VP8 ', 'ascii'),
  Buffer.alloc(12),
]);

describe('User profile, avatar upload, password change & official oauth path', () => {
  it('migrates legacy SQLite DB missing avatar_url and supports profile + avatar + password lifecycle', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-legacy-migration-'));
    const legacySqlite = join(tmpDir, 'legacy.sqlite');
    try {
      // Simulate pre-0004 database lacking avatar_url column on users
      const raw = new Database(legacySqlite);
      raw.exec(`
        CREATE TABLE users (
          id TEXT PRIMARY KEY,
          username TEXT NOT NULL UNIQUE,
          email TEXT NOT NULL UNIQUE,
          display_name TEXT NOT NULL,
          password_hash TEXT,
          auth_provider TEXT NOT NULL DEFAULT 'password',
          external_subject TEXT,
          created_at_ms INTEGER NOT NULL,
          updated_at_ms INTEGER NOT NULL
        );
      `);
      raw.close();

      await withTempCloudServer(
        {
          config: {
            sqlitePath: legacySqlite,
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            avatarStorageRoot: join(tmpDir, 'avatars'),
          },
        },
        async ({ server }) => {
          const info = await apiJson(server.baseUrl, '/api/v1/server-info');
          expect(info.status).toBe(200);
          expect(info.json.data.oauth.authorizationEndpoint).toBe('/login');
          expect(info.json.data.capabilities.emailVerification).toBe(false);

          const fallbackAuthz = await fetch(
            `${server.baseUrl}/auth/authorize?client_id=wisle-desktop&redirect_uri=${encodeURIComponent('http://127.0.0.1:4555/auth/callback')}&code_challenge=${'a'.repeat(43)}&code_challenge_method=S256&state=s1`,
          );
          expect(fallbackAuthz.status).toBe(200);

          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'ayase',
              email: 'ayase@whaleisle.net',
              password: 'initial-password-123',
              displayName: 'Ayase',
            },
          });
          expect(reg.status).toBe(201);
          expect(reg.json.data.user.avatarUrl).toBeNull();
          const token = (reg.json.data.tokens?.accessToken ?? reg.json.data.accessToken) as string;

          // Update displayName and reject empty string
          const badPatch = await apiJson(server.baseUrl, '/api/v1/auth/me', {
            method: 'PATCH',
            token,
            body: { displayName: '   ' },
          });
          expect(badPatch.status).toBe(400);

          const patched = await apiJson(server.baseUrl, '/api/v1/auth/me', {
            method: 'PATCH',
            token,
            body: { displayName: 'Ayase Updated' },
          });
          expect(patched.status).toBe(200);
          expect(patched.json.data.user.displayName).toBe('Ayase Updated');

          // Reject fake SVG disguised as PNG
          const fakeAvatar = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: {
              dataUrl: `data:image/png;base64,${Buffer.from('<svg></svg>', 'utf8').toString('base64')}`,
            },
          });
          expect(fakeAvatar.status).toBe(400);

          // Reject oversized > 1 MiB
          const hugeAvatar = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: {
              contentBase64: Buffer.concat([TINY_PNG, Buffer.alloc(1_049_000)]).toString('base64'),
            },
          });
          expect(hugeAvatar.status).toBe(400);

          // Valid PNG upload
          const upPng = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: {
              dataUrl: `data:image/png;base64,${TINY_PNG.toString('base64')}`,
            },
          });
          expect(upPng.status).toBe(201);
          const firstAvatarUrl = upPng.json.data.avatarUrl as string;
          expect(firstAvatarUrl).toMatch(/^\/api\/v1\/auth\/avatars\/usr_[a-z0-9_-]+\.png$/i);

          const fetchPng = await fetch(`${server.baseUrl}${firstAvatarUrl}`);
          expect(fetchPng.status).toBe(200);
          expect(fetchPng.headers.get('content-type')).toBe('image/png');
          expect(fetchPng.headers.get('x-content-type-options')).toBe('nosniff');

          // Replace with JPEG via multipart, confirm old PNG deleted
          const form = new FormData();
          form.set('file', new Blob([TINY_JPEG], { type: 'image/jpeg' }), 'avatar.jpg');
          const upJpegRes = await fetch(`${server.baseUrl}/api/v1/auth/me/avatar`, {
            method: 'POST',
            headers: { authorization: `Bearer ${token}` },
            body: form,
          });
          expect(upJpegRes.status).toBe(201);
          const upJpegJson = (await upJpegRes.json()) as { data: { avatarUrl: string } };
          expect(upJpegJson.data.avatarUrl).toMatch(/\.jpg$/);
          expect((await fetch(`${server.baseUrl}${firstAvatarUrl}`)).status).toBe(404);
          expect((await fetch(`${server.baseUrl}${upJpegJson.data.avatarUrl}`)).headers.get('content-type')).toBe(
            'image/jpeg',
          );

          // Replace with WebP
          const upWebp = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: { contentBase64: TINY_WEBP.toString('base64') },
          });
          expect(upWebp.status).toBe(201);
          expect(upWebp.json.data.avatarUrl).toMatch(/\.webp$/);

          // Clear avatar back to null & verify deleted
          const cleared = await apiJson(server.baseUrl, '/api/v1/auth/me', {
            method: 'PATCH',
            token,
            body: { avatarUrl: null },
          });
          expect(cleared.status).toBe(200);
          expect(cleared.json.data.user.avatarUrl).toBeNull();
          expect((await fetch(`${server.baseUrl}${upWebp.json.data.avatarUrl}`)).status).toBe(404);

          // Password change validation & login verification
          const badPw = await apiJson(server.baseUrl, '/api/v1/auth/password', {
            method: 'POST',
            token,
            body: { currentPassword: 'wrong-password', newPassword: 'new-password-456' },
          });
          expect(badPw.status).toBe(401);

          const goodPw = await apiJson(server.baseUrl, '/api/v1/auth/password', {
            method: 'POST',
            token,
            body: { currentPassword: 'initial-password-123', newPassword: 'new-password-456' },
          });
          expect(goodPw.status).toBe(200);

          const oldLogin = await apiJson(server.baseUrl, '/api/v1/auth/login', {
            method: 'POST',
            body: { usernameOrEmail: 'ayase@whaleisle.net', password: 'initial-password-123' },
          });
          expect(oldLogin.status).toBe(401);

          const newLogin = await apiJson(server.baseUrl, '/api/v1/auth/login', {
            method: 'POST',
            body: { usernameOrEmail: 'ayase@whaleisle.net', password: 'new-password-456' },
          });
          expect(newLogin.status).toBe(200);
          expect(newLogin.json.data.user.displayName).toBe('Ayase Updated');
        },
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('reports emailVerification capability as false even when smtpConfigured is set', async () => {
    await withTempCloudServer(
      {
        config: {
          smtpConfigured: true,
        },
      },
      async ({ server }) => {
        const info = await apiJson(server.baseUrl, '/api/v1/server-info');
        expect(info.status).toBe(200);
        expect(info.json.data.capabilities.emailVerification).toBe(false);
      },
    );
  });
});
