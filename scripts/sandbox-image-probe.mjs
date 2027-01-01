// Host-side local sandbox image acceptance runner.
// Starts a throwaway, network-isolated container pinned by immutable image ID,
// verifies the container's image ID, and executes the in-image probe script that
// was baked into the image at build time. Never pushes or logs into a registry.
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const IMAGE_ID_PATTERN = /^sha256:[a-f0-9]{64}$/;
export const IN_IMAGE_PROBE_PATH = '/opt/wisle/harness/node_modules/wisle-sandbox-plugin/image-probe.mjs';

export function inspectLocalImageId(ref, { dockerBin = process.env.WISLE_DOCKER_BIN || 'docker', cwd, spawnSyncImpl = spawnSync } = {}) {
  const result = spawnSyncImpl(dockerBin, ['image', 'inspect', '--format', '{{.Id}}', ref], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`docker image inspect failed for ${ref}: ${String(result.stderr || '').trim() || result.status}`);
  }
  const id = String(result.stdout || '').trim();
  if (!IMAGE_ID_PATTERN.test(id)) {
    throw new Error(`Unexpected image ID for ${ref}: ${JSON.stringify(id)}`);
  }
  return id;
}

export function runSandboxImageProbe(options, deps = {}) {
  const dockerBin = options.dockerBin || deps.dockerBin || process.env.WISLE_DOCKER_BIN || 'docker';
  const cwd = options.cwd || deps.cwd || process.cwd();
  const spawnSyncImpl = deps.spawnSyncImpl || spawnSync;
  const imageId = options.imageId;

  if (typeof imageId !== 'string' || !IMAGE_ID_PATTERN.test(imageId)) {
    return { ok: false, stage: 'image-id', imageId: imageId || '', message: `Refusing unpinned image reference: ${String(imageId)}` };
  }

  const label = 'wisle.sandbox.probe=' + randomUUID();
  const name = 'wisle-sandbox-probe-' + randomUUID().slice(0, 12);
  const token = randomUUID();
  const runArgs = [
    'run', '--detach', '--pull=never', '--network', 'none', '--name', name,
    '--label', label,
    '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=256', '--memory=2g',
    '-e', 'WISLE_SPACE_ID=' + name,
    '-e', 'WISLE_SANDBOX_INTERNAL_TOKEN=' + token,
    '-e', 'DEEPSEEK_API_KEY=loopback-only',
    '-e', 'DEEPSEEK_BASE_URL=http://127.0.0.1:1',
    '-e', 'WISLE_SANDBOX_STUB=0',
    '-e', 'WISLE_HARNESS_ENTRY=',
    imageId,
  ];

  const capture = (args, timeout = 60000) =>
    spawnSyncImpl(dockerBin, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout });

  let target = name;
  let started = false;
  try {
    const run = capture(runArgs, 120000);
    if (run.error) throw run.error;
    if (run.status !== 0) {
      return { ok: false, stage: 'docker-run', imageId, message: String(run.stderr || `docker run exited ${run.status}`).trim() };
    }
    started = true;
    const cid = String(run.stdout || '').trim();
    if (cid) target = cid;

    const containerInspect = capture(['container', 'inspect', '--format', '{{.Image}}', target]);
    if (containerInspect.error) throw containerInspect.error;
    if (containerInspect.status !== 0) {
      return { ok: false, stage: 'container-inspect', imageId, message: String(containerInspect.stderr || 'container inspect failed') };
    }
    const containerImageId = String(containerInspect.stdout || '').trim();
    if (containerImageId !== imageId) {
      return {
        ok: false,
        stage: 'container-image-mismatch',
        imageId,
        containerImageId,
        message: `Probe container runs ${containerImageId}, expected ${imageId}`,
      };
    }

    const probe = spawnSyncImpl(dockerBin, ['exec', target, 'node', IN_IMAGE_PROBE_PATH], {
      cwd,
      stdio: 'inherit',
      timeout: 150000,
    });
    if (probe.error) throw probe.error;
    if (probe.status !== 0) {
      return { ok: false, stage: 'in-image-probe', imageId, message: `In-image RPC probe exited with ${probe.status ?? probe.signal}` };
    }
    return { ok: true, stage: 'verified', imageId, containerImageId, container: target };
  } catch (err) {
    return { ok: false, stage: 'exception', imageId, message: err instanceof Error ? err.message : String(err) };
  } finally {
    if (started) {
      try {
        capture(['rm', '--force', '--volumes', target]);
      } catch {
        // Cleanup is best-effort and never masks the verification outcome.
      }
    }
  }
}

const isMain = typeof process.argv[1] === 'string' &&
  pathToFileURL(process.argv[1]).href === import.meta.url;

if (isMain) {
  try {
    const ref = process.argv[2] || process.env.WISLE_SANDBOX_IMAGE || '';
    const imageId = IMAGE_ID_PATTERN.test(ref) ? ref : inspectLocalImageId(ref);
    const out = runSandboxImageProbe({ imageId });
    console.log(JSON.stringify(out, null, 2));
    process.exitCode = out.ok ? 0 : 1;
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
