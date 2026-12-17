import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
import { computeBundleSha256, type BundleManifestV1 } from '../src/modules/runtime/bundle-service.js';
import {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_ENV,
} from '../src/modules/runtime/docker-sandbox-driver.js';
import {
  BUNDLED_SANDBOX_ENTRYPOINT_PATH,
  buildSelfHostedRunnerConfig,
} from '../src/modules/runtime/self-hosted-runner.js';
import { apiJson, withTempCloudServer } from './helpers.js';

function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

const JWT_SECRET = 'test-jwt-signing-secret-must-be-at-least-32-chars';

describe('Docker-less self-hosted: real SelfHostedProcessSandboxDriver + docker/sandbox-entrypoint.mjs', () => {
  it('defaults the runner entry to the bundled sandbox entrypoint and injects the internal token + runner id only at spawn time', () => {
    const config = createConfig({ jwtSecret: JWT_SECRET, runnerWorkspaceRoot: './tmp-never-created' });
    expect(existsSync(BUNDLED_SANDBOX_ENTRYPOINT_PATH)).toBe(true);
    const spec = buildSelfHostedRunnerConfig(config, {
      spaceId: 'spc_default_entry',
      runnerId: 'proc_default_entry',
      executionOwnerId: 'usr_o',
      actorUserId: 'usr_a',
    });
    expect(resolve(spec.harnessEntryPath)).toBe(resolve(BUNDLED_SANDBOX_ENTRYPOINT_PATH));
    expect(spec.env.WISLE_RUNNER_ID).toBe('proc_default_entry');
    // The persisted/public launch spec must never embed the internal token.
    expect(spec.env[SANDBOX_INTERNAL_TOKEN_ENV]).toBeUndefined();
  });

  it(
    'runs prepare -> commit -> export-active(includeWorkspace) against a real spawned sandbox subprocess without leaking the internal token',
    async () => {
      await withTempCloudServer({ config: { jwtSecret: JWT_SECRET } }, async ({ server }) => {
        const reg = await apiJson<any>(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'shpuser', email: 'shpuser@example.com', password: 'Password123!' },
        });
        expect(reg.status).toBe(201);
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;
        const internalToken = deriveSandboxInternalToken({ jwtSecret: JWT_SECRET }, spaceId);

        const fileBuf = Buffer.from('export const version = 1;\n', 'utf8');
        const wsEntries = [
          {
            relPath: 'index.js',
            sha256: sha256Hex(fileBuf),
            bytes: fileBuf.byteLength,
            mode: 0o644,
            contentBase64: fileBuf.toString('base64'),
          },
        ];
        const wsDigest = sha256Hex(
          Buffer.from(
            JSON.stringify(
              wsEntries.map((e) => ({
                relPath: e.relPath,
                sha256: e.sha256,
                bytes: e.bytes,
                mode: e.mode,
              })),
            ),
            'utf8',
          ),
        );
        const wsGzip = gzipSync(Buffer.from(JSON.stringify({ entries: wsEntries }), 'utf8'));
        const workspaceSnapshot = {
          specVersion: 1 as const,
          projectName: 'shp-proj',
          workspaceSlug: 'shp-proj-12345678',
          excludedRules: ['.git', 'node_modules'],
          fileCount: 1,
          totalBytes: fileBuf.byteLength,
          workspaceDigest: wsDigest,
          codec: 'gzip' as const,
          archiveSha256: sha256Hex(wsGzip),
          archiveBase64: wsGzip.toString('base64'),
        };

        const evtLine = JSON.stringify({
          type: 'user/message',
          seq: 0,
          time: 1700000000000,
          surfaceOp: 'append',
          data: { text: 'move project to docker-less self-hosted sandbox' },
          ignorable: false,
        });
        const uncompressedEvt = Buffer.from(evtLine, 'utf8');
        const compressedEvt = gzipSync(uncompressedEvt);
        const manifest: BundleManifestV1 = {
          bundleVersion: '1.0',
          sessionId: 'lses_shp_1',
          spaceId,
          title: 'Self-hosted Process Session',
          createdAtMs: 1700000000000,
          exportedAtMs: 1700000001000,
          sourceRuntime: {
            kind: 'desktop',
            os: 'win32',
            arch: 'x64',
            harnessFormatVersion: 4,
            clientVersion: '0.4.0',
          },
          workspaceRef: { mode: 'logical-folder', logicalRepoKey: 'folder:shp-proj', relativeSubdir: '.' },
          lineage: {
            origin: 'primary',
            parentSessionId: null,
            isSeeded: false,
            inheritedEventCount: 0,
            delegationDepth: 0,
            agentPreset: null,
          },
          eventsDigest: {
            codec: 'gzip',
            sha256Uncompressed: sha256Hex(uncompressedEvt),
            sha256Compressed: sha256Hex(compressedEvt),
            uncompressedBytes: uncompressedEvt.byteLength,
            compressedBytes: compressedEvt.byteLength,
            eventCount: 1,
            firstSeq: 0,
            lastSeq: 0,
          },
          attachments: [],
        };
        const bundleSha256 = computeBundleSha256(manifest);
        const rootDigest = sha256Hex('shp-root-digest-1');
        const opId = 'sw_shp_ws_1';

        const created = await apiJson<any>(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
          method: 'POST',
          token,
          body: {
            operationId: opId,
            resourceKind: 'session',
            resourceId: 'lses_shp_1',
            sourceHost: { kind: 'local', hostId: 'dev_1' },
            sourceEpoch: 1,
            targetHost: { kind: 'cloud-sandbox', spaceId },
          },
        });
        expect(created.status).toBe(201);
        const cloudSessionId = created.json.data.switch.preallocatedTargetIds.rawSessionId as string;

        const sealed = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${opId}/seal`,
          { method: 'POST', token, body: { rootDigest, tailSeq: 0 } },
        );
        expect(sealed.status).toBe(200);

        // prepare transparently starts the real self_hosted_process runtime (real child process).
        const prepared = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${opId}/prepare`,
          {
            method: 'POST',
            token,
            body: {
              materializeOnSandbox: true,
              staging: true,
              rootDigest,
              bundle: {
                bundleSha256,
                manifest,
                eventsGzipBase64: compressedEvt.toString('base64'),
                blobs: {},
              },
              workspaceSnapshot,
            },
          },
        );
        expect(prepared.status, JSON.stringify(prepared.json)).toBe(200);
        const receipt = prepared.json.data.switch.verifiedReceipt;
        expect(receipt.workspaceSynced).toBe(true);
        expect(receipt.workspaceDigest).toBe(wsDigest);
        expect(receipt.workspaceFileCount).toBe(1);

        const committed = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${opId}/commit`,
          { method: 'POST', token },
        );
        expect(committed.status, JSON.stringify(committed.json)).toBe(200);
        expect(committed.json.data.activation.status).toBe('activated');

        // runtime/status must expose the real child but never the internal token.
        const status = await apiJson<any>(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/status`, {
          token,
        });
        expect(status.status).toBe(200);
        expect(status.json.data.executionMode).toBe('self_hosted_process');
        expect(status.json.data.state).toBe('running');
        expect(resolve(status.json.data.runnerSpec.harnessEntryPath)).toBe(
          resolve(BUNDLED_SANDBOX_ENTRYPOINT_PATH),
        );
        const serializedStatus = JSON.stringify(status.json);
        expect(status.json.data.runnerSpec.env[SANDBOX_INTERNAL_TOKEN_ENV]).toBeUndefined();
        expect(status.json.data.runnerSpec.env.WISLE_JWT_SECRET).toBeUndefined();
        expect(serializedStatus).not.toContain(internalToken);
        expect(serializedStatus).not.toContain(JWT_SECRET);

        // The real child process did receive the token (env key present, value never echoed).
        const health = (await (await fetch(`${status.json.data.upstreamBaseUrl}/healthz`)).json()) as {
          envKeys: string[];
        };
        expect(health.envKeys).toContain(SANDBOX_INTERNAL_TOKEN_ENV);
        expect(health.envKeys).toContain('WISLE_RUNNER_ID');
        expect(health.envKeys).not.toContain('WISLE_JWT_SECRET');
        expect(health.envKeys).not.toContain('WISLE_CREDENTIALS_MASTER_KEY');

        // Cloud-side code edit + export-active with workspace roundtrip.
        const sandboxCwd = receipt.cwd as string;
        expect(readFileSync(join(sandboxCwd, 'index.js'), 'utf8')).toBe('export const version = 1;\n');
        writeFileSync(join(sandboxCwd, 'index.js'), 'export const version = 2;\n', 'utf8');

        const exported = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${cloudSessionId}/export-active`,
          {
            method: 'POST',
            token,
            body: { freezeOperationId: 'sw_shp_ws_back_1', includeWorkspace: true },
          },
        );
        expect(exported.status, JSON.stringify(exported.json)).toBe(200);
        const expData = exported.json.data;
        expect(expData.bundleSha256).toBe(computeBundleSha256(expData.manifest));
        expect(expData.workspaceSnapshot).toBeDefined();
        expect(expData.workspaceSnapshot.workspaceSlug).toBe('shp-proj-12345678');
        const outArchive = JSON.parse(
          gunzipSync(Buffer.from(expData.workspaceSnapshot.archiveBase64, 'base64')).toString('utf8'),
        ) as { entries: Array<{ relPath: string; contentBase64: string }> };
        expect(outArchive.entries.length).toBe(1);
        expect(Buffer.from(outArchive.entries[0]!.contentBase64, 'base64').toString('utf8')).toBe(
          'export const version = 2;\n',
        );

        // BUG-017 & BUG-018: newly created empty sandbox session is blank:true AND initialized on disk for export-active.
        const createRes = await fetch(`${status.json.data.upstreamBaseUrl}/api/host/rpc`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ method: 'session.create', payload: {} }),
        });
        expect(createRes.status).toBe(200);
        const createJson = (await createRes.json()) as {
          ok: boolean;
          value: { sessionId: string; blank: boolean; projections: { values: { sessionListMetadata: { blank: boolean } } } };
        };
        expect(createJson.ok).toBe(true);
        expect(createJson.value.blank).toBe(true);
        expect(createJson.value.projections.values.sessionListMetadata.blank).toBe(true);

        const blankExport = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${createJson.value.sessionId}/export-active`,
          { method: 'POST', token, body: { freezeOperationId: 'sw_blank_export_1' } },
        );
        expect(blankExport.status, JSON.stringify(blankExport.json)).toBe(200);
        expect(blankExport.json.data.manifest.sessionId).toBe(createJson.value.sessionId);
      });
    },
    60_000,
  );
});
