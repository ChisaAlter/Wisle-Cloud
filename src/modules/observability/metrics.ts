import type { Context, MiddlewareHandler } from 'hono';
import type { DbDialect, WisleCloudConfig } from '../../config.js';
import {
  checkDatabaseHealth,
  type AnyDatabaseHandle,
  type DatabaseHealthStatus,
} from '../../db/index.js';
import type { AppEnv } from '../../shared/http.js';

export const HTTP_DURATION_BUCKETS_SEC = [
  0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
] as const;

export interface ConfigReadinessStatus {
  ok: boolean;
  jwtSecretReady: boolean;
  masterKeyReady: boolean;
  keySeparationReady: boolean;
  databaseConfigReady: boolean;
}

export interface ReadinessEvaluation {
  ok: boolean;
  status: 'ready' | 'not_ready';
  serverId: string;
  dialect: DbDialect;
  timestampMs: number;
  checks: {
    database: DatabaseHealthStatus;
    config: ConfigReadinessStatus;
  };
}

export interface RunningSandboxSnapshot {
  total: number;
  selfHostedProcess: number;
  cloudSandbox: number;
}

export interface MetricsLiveSources {
  serverId: string;
  getActiveTunnelDevices(): number;
  getRunningSandboxes(): RunningSandboxSnapshot;
}

export interface HttpRouteMetricEntry {
  method: string;
  route: string;
  status: number;
  count: number;
}

export interface MetricsJsonSnapshot {
  ok: true;
  serverId: string;
  uptimeSec: number;
  http: {
    totalRequests: number;
    routes: HttpRouteMetricEntry[];
    durationSeconds: {
      buckets: Array<{ le: string; count: number }>;
      sum: number;
      count: number;
    };
  };
  activeTunnelDevices: number;
  runningSandboxes: RunningSandboxSnapshot;
  processMemoryBytes: {
    rss: number;
    heapTotal: number;
    heapUsed: number;
    external: number;
    arrayBuffers: number;
  };
}

const KNOWN_ID_SEGMENT_RE =
  /^(?:usr|spc|spm|ses|sse|dev|mch|cred|crd|hnd|apr|grn|grt|sg|bnd|sbx|proc|mcps|ext|sub|subp|rcd|red|rdm|aud|admop|scfg|qta|bot|dsp|disp|inv|arinv|argrt|sw|run|tsk|led|usg|ba|lsrv|eid|att|evt|req|move|wks)_[A-Za-z0-9_-]+$/;
const PEER_ID_SEGMENT_RE = /^(?:peer|ws)(?:~|%7e)[A-Za-z0-9._~:%-]+$/i;
const HEX_OR_UUID_RE = /^[0-9a-f]{16,}$|^[0-9a-f]{8}-[0-9a-f-]{27,}$/i;

function normalizePathSegment(seg: string): string {
  if (!seg) return seg;
  if (
    KNOWN_ID_SEGMENT_RE.test(seg) ||
    PEER_ID_SEGMENT_RE.test(seg) ||
    HEX_OR_UUID_RE.test(seg)
  ) {
    return ':id';
  }
  return seg;
}

export function normalizeMetricPath(pathname: string): string {
  if (pathname.startsWith('/spaces/')) {
    const rest = pathname.slice('/spaces/'.length);
    const slashIdx = rest.indexOf('/');
    if (slashIdx === -1) return '/spaces/:spaceId';
    const sub = rest.slice(slashIdx);
    if (sub === '/api' || sub.startsWith('/api/')) {
      return '/spaces/:spaceId/api/*';
    }
    const normalizedSub = sub.split('/').map(normalizePathSegment).join('/');
    return `/spaces/:spaceId${normalizedSub}`;
  }
  const segments = pathname.split('/').map(normalizePathSegment);
  return segments.join('/') || '/';
}

export function checkConfigReadiness(
  config: WisleCloudConfig,
  dbHandle: AnyDatabaseHandle,
): ConfigReadinessStatus {
  const jwtSecretReady =
    typeof config.jwtSecret === 'string' && config.jwtSecret.trim().length >= 32;
  const masterKeyReady =
    Buffer.isBuffer(config.credentialsMasterKey) &&
    config.credentialsMasterKey.length === 32 &&
    !config.credentialsMasterKey.every((byte) => byte === 0);
  const keySeparationReady =
    jwtSecretReady &&
    masterKeyReady &&
    !Buffer.from(config.jwtSecret, 'utf8').equals(config.credentialsMasterKey) &&
    config.jwtSecret !== config.credentialsMasterKey.toString('hex');
  const databaseConfigReady =
    dbHandle.dialect === 'postgresql'
      ? Boolean(config.databaseUrl?.trim()) || dbHandle.pool !== undefined
      : Boolean(config.sqlitePath?.trim());

  return {
    ok: jwtSecretReady && masterKeyReady && keySeparationReady && databaseConfigReady,
    jwtSecretReady,
    masterKeyReady,
    keySeparationReady,
    databaseConfigReady,
  };
}

export async function evaluateReadiness(
  config: WisleCloudConfig,
  dbHandle: AnyDatabaseHandle,
): Promise<ReadinessEvaluation> {
  const [database, configStatus] = await Promise.all([
    checkDatabaseHealth(dbHandle),
    Promise.resolve(checkConfigReadiness(config, dbHandle)),
  ]);
  const ok = database.ok && configStatus.ok;
  return {
    ok,
    status: ok ? 'ready' : 'not_ready',
    serverId: config.serverId,
    dialect: dbHandle.dialect,
    timestampMs: Date.now(),
    checks: {
      database,
      config: configStatus,
    },
  };
}

function escapePrometheusLabelValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

function prefersJsonResponse(c: Context<AppEnv>): boolean {
  const format = c.req.query('format');
  if (format === 'json') return true;
  if (format === 'prometheus' || format === 'text') return false;

  const accept = (c.req.header('accept') || '').toLowerCase();
  if (!accept.includes('application/json')) return false;
  const jsonIdx = accept.indexOf('application/json');
  const textIdx = accept.indexOf('text/plain');
  return textIdx === -1 || jsonIdx < textIdx;
}

export class CloudMetricsRegistry {
  private readonly startedAtMs = Date.now();
  private readonly requestCounts = new Map<string, HttpRouteMetricEntry>();
  private readonly durationBucketCounts = new Array<number>(HTTP_DURATION_BUCKETS_SEC.length).fill(
    0,
  );
  private totalRequests = 0;
  private durationSumSec = 0;

  getUptimeSec(): number {
    return Math.max(0, (Date.now() - this.startedAtMs) / 1000);
  }

  getTotalHttpRequests(): number {
    return this.totalRequests;
  }

  observeHttpRequest(method: string, pathname: string, status: number, durationSec: number): void {
    const normMethod = method.toUpperCase();
    const route = normalizeMetricPath(pathname);
    const key = `${normMethod}\0${route}\0${status}`;
    const existing = this.requestCounts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      this.requestCounts.set(key, { method: normMethod, route, status, count: 1 });
    }

    this.totalRequests += 1;
    const safeDuration = Number.isFinite(durationSec) && durationSec >= 0 ? durationSec : 0;
    this.durationSumSec += safeDuration;

    for (let i = 0; i < HTTP_DURATION_BUCKETS_SEC.length; i += 1) {
      if (safeDuration <= HTTP_DURATION_BUCKETS_SEC[i]!) {
        this.durationBucketCounts[i] = (this.durationBucketCounts[i] ?? 0) + 1;
      }
    }
  }

  createHttpMiddleware(): MiddlewareHandler<AppEnv> {
    return async (c, next) => {
      const startedNs = process.hrtime.bigint();
      try {
        await next();
      } finally {
        const elapsedNs = process.hrtime.bigint() - startedNs;
        const durationSec = Number(elapsedNs) / 1_000_000_000;
        const pathname = new URL(c.req.url).pathname;
        const status = c.res?.status ?? 500;
        this.observeHttpRequest(c.req.method, pathname, status, durationSec);
      }
    };
  }

  snapshotJson(sources: MetricsLiveSources): MetricsJsonSnapshot {
    const mem = process.memoryUsage();
    const buckets = HTTP_DURATION_BUCKETS_SEC.map((le, idx) => ({
      le: String(le),
      count: this.durationBucketCounts[idx] ?? 0,
    }));
    buckets.push({ le: '+Inf', count: this.totalRequests });

    return {
      ok: true,
      serverId: sources.serverId,
      uptimeSec: Math.max(0, (Date.now() - this.startedAtMs) / 1000),
      http: {
        totalRequests: this.totalRequests,
        routes: Array.from(this.requestCounts.values()),
        durationSeconds: {
          buckets,
          sum: this.durationSumSec,
          count: this.totalRequests,
        },
      },
      activeTunnelDevices: sources.getActiveTunnelDevices(),
      runningSandboxes: sources.getRunningSandboxes(),
      processMemoryBytes: {
        rss: mem.rss,
        heapTotal: mem.heapTotal,
        heapUsed: mem.heapUsed,
        external: mem.external,
        arrayBuffers: mem.arrayBuffers,
      },
    };
  }

  renderPrometheusText(sources: MetricsLiveSources): string {
    const snap = this.snapshotJson(sources);
    const lines: string[] = [
      '# HELP wisle_http_requests_total Total number of HTTP requests handled by Wisle-Cloud',
      '# TYPE wisle_http_requests_total counter',
    ];

    for (const entry of snap.http.routes) {
      lines.push(
        `wisle_http_requests_total{method="${escapePrometheusLabelValue(entry.method)}",route="${escapePrometheusLabelValue(entry.route)}",status="${entry.status}"} ${entry.count}`,
      );
    }

    lines.push(
      '# HELP wisle_http_request_duration_seconds HTTP request duration histogram in seconds',
      '# TYPE wisle_http_request_duration_seconds histogram',
    );
    for (const bucket of snap.http.durationSeconds.buckets) {
      lines.push(`wisle_http_request_duration_seconds_bucket{le="${bucket.le}"} ${bucket.count}`);
    }
    lines.push(`wisle_http_request_duration_seconds_sum ${snap.http.durationSeconds.sum}`);
    lines.push(`wisle_http_request_duration_seconds_count ${snap.http.durationSeconds.count}`);

    lines.push(
      '# HELP wisle_active_tunnel_devices Number of currently active WebSocket device tunnels',
      '# TYPE wisle_active_tunnel_devices gauge',
      `wisle_active_tunnel_devices ${snap.activeTunnelDevices}`,
    );

    lines.push(
      '# HELP wisle_running_sandboxes Number of running Space sandboxes by execution mode',
      '# TYPE wisle_running_sandboxes gauge',
      `wisle_running_sandboxes{mode="self_hosted_process"} ${snap.runningSandboxes.selfHostedProcess}`,
      `wisle_running_sandboxes{mode="cloud_sandbox"} ${snap.runningSandboxes.cloudSandbox}`,
      '# HELP wisle_running_sandboxes_total Total number of running Space sandboxes',
      '# TYPE wisle_running_sandboxes_total gauge',
      `wisle_running_sandboxes_total ${snap.runningSandboxes.total}`,
    );

    lines.push(
      '# HELP wisle_process_memory_rss_bytes Resident set size of the Node.js process in bytes',
      '# TYPE wisle_process_memory_rss_bytes gauge',
      `wisle_process_memory_rss_bytes ${snap.processMemoryBytes.rss}`,
      '# HELP wisle_process_memory_heap_total_bytes Total V8 heap size in bytes',
      '# TYPE wisle_process_memory_heap_total_bytes gauge',
      `wisle_process_memory_heap_total_bytes ${snap.processMemoryBytes.heapTotal}`,
      '# HELP wisle_process_memory_heap_used_bytes Used V8 heap size in bytes',
      '# TYPE wisle_process_memory_heap_used_bytes gauge',
      `wisle_process_memory_heap_used_bytes ${snap.processMemoryBytes.heapUsed}`,
      '# HELP wisle_process_memory_external_bytes External memory used by C++ objects in bytes',
      '# TYPE wisle_process_memory_external_bytes gauge',
      `wisle_process_memory_external_bytes ${snap.processMemoryBytes.external}`,
      '# HELP wisle_process_memory_array_buffers_bytes ArrayBuffer memory in bytes',
      '# TYPE wisle_process_memory_array_buffers_bytes gauge',
      `wisle_process_memory_array_buffers_bytes ${snap.processMemoryBytes.arrayBuffers}`,
      '# HELP wisle_process_uptime_seconds Process uptime in seconds',
      '# TYPE wisle_process_uptime_seconds gauge',
      `wisle_process_uptime_seconds ${snap.uptimeSec}`,
    );

    return `${lines.join('\n')}\n`;
  }
}

export function createObservabilityHandlers(deps: {
  config: WisleCloudConfig;
  dbHandle: AnyDatabaseHandle;
  metrics: CloudMetricsRegistry;
  sources: MetricsLiveSources;
}) {
  const handleReadyz = async (c: Context<AppEnv>) => {
    const result = await evaluateReadiness(deps.config, deps.dbHandle);
    return c.json(result, result.ok ? 200 : 503);
  };

  const handleMetrics = (c: Context<AppEnv>) => {
    if (prefersJsonResponse(c)) {
      return c.json(deps.metrics.snapshotJson(deps.sources), 200);
    }
    return new Response(deps.metrics.renderPrometheusText(deps.sources), {
      status: 200,
      headers: {
        'content-type': 'text/plain; version=0.0.4; charset=utf-8',
        'cache-control': 'no-store',
      },
    });
  };

  return { handleReadyz, handleMetrics };
}
