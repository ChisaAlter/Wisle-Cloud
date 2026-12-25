import { lookup as dnsLookupNative } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { ServerMode, WisleCloudConfig } from '../config.js';
import { AppError } from './errors.js';

export const DEFAULT_OUTBOUND_TIMEOUT_MS = 10_000;
export const DEFAULT_OUTBOUND_MAX_RESPONSE_BYTES = 64 * 1024;

export interface DnsLookupRecord {
  address: string;
  family: 4 | 6;
}

export type DnsLookupAllFn = (hostname: string) => Promise<DnsLookupRecord[]>;

export interface OutboundHttpPolicy {
  serverMode: ServerMode;
  allowPrivateEndpoints: boolean;
  allowedPrivateHosts: readonly string[];
  timeoutMs?: number;
  maxResponseBytes?: number;
  dnsLookup?: DnsLookupAllFn;
}

export type OutboundHttpErrorReason =
  | 'INVALID_URL'
  | 'BLOCKED_TARGET'
  | 'DNS_RESOLUTION_FAILED'
  | 'REDIRECT_BLOCKED'
  | 'TIMEOUT'
  | 'RESPONSE_TOO_LARGE'
  | 'NETWORK_ERROR';

export class OutboundHttpError extends Error {
  readonly reason: OutboundHttpErrorReason;
  readonly detail?: string;

  constructor(reason: OutboundHttpErrorReason, message: string, detail?: string) {
    super(message);
    this.name = 'OutboundHttpError';
    this.reason = reason;
    this.detail = detail;
  }
}

export interface SecurePostOptions {
  policy: OutboundHttpPolicy;
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export interface SecureHttpResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  text(): string;
  json(): unknown;
}

function stripBrackets(host: string): string {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  return host;
}

export function normalizeHostEntry(host: string): string {
  return stripBrackets(host.trim().toLowerCase()).replace(/\.+$/, '');
}

export function isAllowedPrivateHost(
  hostname: string,
  allowlist: readonly string[],
): boolean {
  const normalized = normalizeHostEntry(hostname);
  if (!normalized || allowlist.length === 0) return false;
  for (const rawEntry of allowlist) {
    const entry = normalizeHostEntry(rawEntry);
    if (!entry) continue;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1); // '.example.internal'
      if (normalized.length > suffix.length && normalized.endsWith(suffix)) {
        return true;
      }
    } else if (normalized === entry) {
      return true;
    }
  }
  return false;
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function ipv4InCidr(ipNum: number, baseIp: string, prefixLen: number): boolean {
  const base = parseIpv4ToUint32(baseIp);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (base & mask);
}

const DISALLOWED_IPV4_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], // Unspecified / "this network"
  ['10.0.0.0', 8], // RFC 1918 private
  ['100.64.0.0', 10], // RFC 6598 CGNAT / shared address space
  ['127.0.0.0', 8], // Loopback
  ['169.254.0.0', 16], // Link-local (includes cloud metadata 169.254.169.254)
  ['172.16.0.0', 12], // RFC 1918 private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.88.99.0', 24], // 6to4 relay anycast
  ['192.168.0.0', 16], // RFC 1918 private
  ['198.18.0.0', 15], // Benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // Multicast
  ['240.0.0.0', 4], // Reserved & broadcast (255.255.255.255)
];

export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  if (rawIp.includes('%')) return null; // Zone-scoped addresses are never globally routable
  const lower = rawIp.toLowerCase();

  let working = lower;
  // Handle dotted-quad IPv4 tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const ipv4Tail = working.slice(lastColon + 1);
    const v4 = parseIpv4ToUint32(ipv4Tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = working.split(':');
    if (groups.length !== 8) return null;
  }

  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    result = (result << 16n) | BigInt(parseInt(group, 16));
  }
  return result;
}

function ipv6InCidr(ipVal: bigint, baseIp: string, prefixLen: number): boolean {
  const base = parseIpv6ToBigInt(baseIp);
  if (base === null) return false;
  const shift = BigInt(128 - prefixLen);
  return (ipVal >> shift) === (base >> shift);
}

// Non-public sub-ranges inside 2000::/3 global unicast space
const DISALLOWED_IPV6_GLOBAL_SUBRANGES: ReadonlyArray<readonly [string, number]> = [
  ['2001::', 32], // Teredo
  ['2001:2::', 48], // Benchmarking
  ['2001:10::', 28], // ORCHID
  ['2001:20::', 28], // ORCHIDv2
  ['2001:db8::', 32], // Documentation
  ['2002::', 16], // 6to4 (can encapsulate private IPv4)
];

/**
 * Returns true if the given IPv4 or IPv6 address is private, loopback, link-local,
 * CGNAT, multicast, IPv4-mapped IPv6, reserved, or unparseable (fail-closed).
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = stripBrackets(rawIp.trim());
  if (!ip || ip.includes('%')) return true;

  const ipVersion = net.isIP(ip);
  if (ipVersion === 4) {
    const num = parseIpv4ToUint32(ip);
    if (num === null) return true;
    return DISALLOWED_IPV4_CIDRS.some(([base, prefix]) => ipv4InCidr(num, base, prefix));
  }

  if (ipVersion === 6) {
    const val = parseIpv6ToBigInt(ip);
    if (val === null) return true;
    // Only 2000::/3 is globally routable IPv6 unicast; everything outside (::/128, ::1/128,
    // ::/96, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, fc00::/7, fe80::/10, fec0::/10, ff00::/8)
    // is non-public or reserved.
    if (!ipv6InCidr(val, '2000::', 3)) {
      return true;
    }
    return DISALLOWED_IPV6_GLOBAL_SUBRANGES.some(([base, prefix]) =>
      ipv6InCidr(val, base, prefix),
    );
  }

  // Unparseable IP string: fail-closed
  return true;
}

const RESERVED_EXACT_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.goog',
  'metadata.google.internal',
  'instance-data',
]);

const RESERVED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
];

/**
 * Returns true if the hostname is a reserved local/internal name (e.g. localhost,
 * *.local, *.internal such as host.docker.internal, or single-label intranet hostnames).
 */
export function isReservedHostname(rawHostname: string): boolean {
  const host = normalizeHostEntry(rawHostname);
  if (!host || host.includes('%')) return true;
  if (RESERVED_EXACT_HOSTNAMES.has(host)) return true;
  if (RESERVED_HOSTNAME_SUFFIXES.some((suffix) => host.endsWith(suffix))) return true;
  // Public DNS hostnames must be multi-label (contain at least one dot).
  if (!host.includes('.')) return true;
  return false;
}

/**
 * Derive an OutboundHttpPolicy from WisleCloudConfig.
 * In `official` mode, private endpoint bypass and allowlists are forcibly disabled.
 */
export function createOutboundPolicyFromConfig(
  config: Pick<
    WisleCloudConfig,
    'serverMode' | 'oauthAllowPrivateEndpoints' | 'oauthAllowedPrivateHosts'
  >,
  overrides: Partial<OutboundHttpPolicy> = {},
): OutboundHttpPolicy {
  const serverMode = overrides.serverMode ?? config.serverMode;
  const allowPrivateEndpoints =
    serverMode === 'official'
      ? false
      : (overrides.allowPrivateEndpoints ?? config.oauthAllowPrivateEndpoints);
  const allowedPrivateHosts =
    serverMode === 'official'
      ? []
      : (overrides.allowedPrivateHosts ?? config.oauthAllowedPrivateHosts);

  return {
    serverMode,
    allowPrivateEndpoints,
    allowedPrivateHosts,
    ...(overrides.timeoutMs !== undefined ? { timeoutMs: overrides.timeoutMs } : {}),
    ...(overrides.maxResponseBytes !== undefined
      ? { maxResponseBytes: overrides.maxResponseBytes }
      : {}),
    ...(overrides.dnsLookup !== undefined ? { dnsLookup: overrides.dnsLookup } : {}),
  };
}

function isPrivateAllowedForHost(unbracketedHost: string, policy: OutboundHttpPolicy): boolean {
  if (policy.serverMode === 'official') return false;
  if (policy.allowPrivateEndpoints) return true;
  return isAllowedPrivateHost(unbracketedHost, policy.allowedPrivateHosts);
}

/**
 * Static write-time & pre-flight URL validator for outbound OAuth / MCP endpoints.
 * Throws `AppError(VALIDATION_ERROR, 400)` on disallowed protocol, embedded credentials,
 * private/reserved IP literals, or reserved internal hostnames.
 */
export function assertSafeOutboundUrl(
  rawUrl: string,
  fieldName: string,
  policy: OutboundHttpPolicy,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must be a valid URL`,
    });
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must use https protocol`,
    });
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must not contain embedded credentials`,
    });
  }

  const unbracketedHost = stripBrackets(parsed.hostname);
  if (!unbracketedHost) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must include a valid hostname`,
    });
  }

  const privateAllowed = isPrivateAllowedForHost(unbracketedHost, policy);

  if (parsed.protocol !== 'https:' && !privateAllowed) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${fieldName} must use https protocol`,
    });
  }

  if (!privateAllowed) {
    const ipVersion = net.isIP(unbracketedHost);
    if (ipVersion === 4 || ipVersion === 6) {
      if (isPrivateOrReservedIp(unbracketedHost)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `${fieldName} targets a disallowed private or reserved IP address`,
        });
      }
    } else if (isReservedHostname(unbracketedHost)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${fieldName} targets a disallowed internal hostname`,
      });
    }
  }

  return parsed;
}

async function resolveAllDnsRecords(
  hostname: string,
  customLookup?: DnsLookupAllFn,
): Promise<DnsLookupRecord[]> {
  if (customLookup) {
    return customLookup(hostname);
  }
  const results = await dnsLookupNative(hostname, { all: true, verbatim: true });
  return results.map((entry) => ({
    address: entry.address,
    family: entry.family === 6 ? 6 : 4,
  }));
}

/**
 * Execute an SSRF-hardened HTTP(S) POST request with:
 * - Static URL re-validation (protects against historical DB records)
 * - Full A & AAAA DNS resolution with all-record public IP validation
 * - Socket-level IP pinning via custom `lookup` callback + preserved Host & TLS SNI
 * - Strict redirect blocking (any 3xx immediately fails)
 * - Wall-clock timeout and streaming response size cap
 */
export async function securePostForm(
  rawUrl: string,
  body: string,
  options: SecurePostOptions,
): Promise<SecureHttpResponse> {
  const { policy } = options;
  const timeoutMs = options.timeoutMs ?? policy.timeoutMs ?? DEFAULT_OUTBOUND_TIMEOUT_MS;
  const maxResponseBytes =
    options.maxResponseBytes ?? policy.maxResponseBytes ?? DEFAULT_OUTBOUND_MAX_RESPONSE_BYTES;

  let parsed: URL;
  try {
    parsed = assertSafeOutboundUrl(rawUrl, 'url', policy);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    const reason: OutboundHttpErrorReason = detail.includes('valid URL')
      ? 'INVALID_URL'
      : 'BLOCKED_TARGET';
    throw new OutboundHttpError(reason, 'Outbound URL rejected by security policy', detail);
  }

  const unbracketedHost = stripBrackets(parsed.hostname);
  const privateAllowed = isPrivateAllowedForHost(unbracketedHost, policy);
  const ipVersion = net.isIP(unbracketedHost);

  let pinnedRecord: DnsLookupRecord;
  if (ipVersion === 4 || ipVersion === 6) {
    if (!privateAllowed && isPrivateOrReservedIp(unbracketedHost)) {
      throw new OutboundHttpError(
        'BLOCKED_TARGET',
        'Target IP address is private or reserved',
        unbracketedHost,
      );
    }
    pinnedRecord = { address: unbracketedHost, family: ipVersion };
  } else {
    let records: DnsLookupRecord[];
    try {
      records = await resolveAllDnsRecords(unbracketedHost, policy.dnsLookup);
    } catch (err) {
      throw new OutboundHttpError(
        'DNS_RESOLUTION_FAILED',
        'Failed to resolve target hostname',
        err instanceof Error ? err.message : String(err),
      );
    }

    if (!records || records.length === 0) {
      throw new OutboundHttpError('DNS_RESOLUTION_FAILED', 'DNS lookup returned no records');
    }

    if (!privateAllowed) {
      for (const rec of records) {
        if (isPrivateOrReservedIp(rec.address)) {
          throw new OutboundHttpError(
            'BLOCKED_TARGET',
            'Resolved DNS record points to a private or reserved IP address',
            rec.address,
          );
        }
      }
    }

    pinnedRecord = records[0]!;
  }

  const bodyBuf = Buffer.from(body, 'utf8');
  const isHttps = parsed.protocol === 'https:';
  const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
  const path = `${parsed.pathname || '/'}${parsed.search || ''}`;

  const headers: Record<string, string> = {
    'content-type': 'application/x-www-form-urlencoded',
    accept: 'application/json',
    ...options.headers,
    host: parsed.host,
    'content-length': String(bodyBuf.byteLength),
  };

  // Pin the verified IP at socket creation time so no second DNS lookup can occur (anti-TOCTOU).
  const pinnedLookup: net.LookupFunction = (_hostname, lookupOpts, callback) => {
    if (typeof lookupOpts === 'function') {
      (lookupOpts as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(
        null,
        pinnedRecord.address,
        pinnedRecord.family,
      );
      return;
    }
    if (lookupOpts && lookupOpts.all) {
      (
        callback as (
          err: NodeJS.ErrnoException | null,
          addresses: Array<{ address: string; family: number }>,
        ) => void
      )(null, [{ address: pinnedRecord.address, family: pinnedRecord.family }]);
      return;
    }
    (callback as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(
      null,
      pinnedRecord.address,
      pinnedRecord.family,
    );
  };

  return new Promise<SecureHttpResponse>((resolve, reject) => {
    let settled = false;
    const finishResolve = (val: SecureHttpResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(overallTimer);
      resolve(val);
    };
    const finishReject = (err: OutboundHttpError) => {
      if (settled) return;
      settled = true;
      clearTimeout(overallTimer);
      reject(err);
    };

    const requestOptions: https.RequestOptions = {
      protocol: parsed.protocol,
      hostname: unbracketedHost,
      port,
      method: 'POST',
      path,
      headers,
      agent: false,
      lookup: pinnedLookup,
      ...(isHttps && ipVersion === 0 ? { servername: unbracketedHost } : {}),
    };

    const req = isHttps
      ? https.request(requestOptions)
      : http.request(requestOptions);

    const overallTimer = setTimeout(() => {
      req.destroy();
      finishReject(new OutboundHttpError('TIMEOUT', 'Outbound HTTP request timed out'));
    }, timeoutMs);
    overallTimer.unref?.();

    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finishReject(new OutboundHttpError('TIMEOUT', 'Outbound HTTP socket timed out'));
    });

    req.on('error', (err) => {
      finishReject(
        new OutboundHttpError('NETWORK_ERROR', 'Outbound HTTP request failed', err.message),
      );
    });

    req.on('response', (res) => {
      const status = res.statusCode ?? 0;

      // Never follow 3xx redirects.
      if (status >= 300 && status < 400) {
        res.resume();
        req.destroy();
        finishReject(
          new OutboundHttpError(
            'REDIRECT_BLOCKED',
            'Outbound HTTP redirects are not permitted',
            `HTTP ${status}`,
          ),
        );
        return;
      }

      const rawContentLength = res.headers['content-length'];
      if (typeof rawContentLength === 'string' && /^\d+$/.test(rawContentLength.trim())) {
        if (Number(rawContentLength.trim()) > maxResponseBytes) {
          res.resume();
          req.destroy();
          finishReject(
            new OutboundHttpError(
              'RESPONSE_TOO_LARGE',
              'Outbound HTTP response exceeds maximum allowed size',
            ),
          );
          return;
        }
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on('data', (chunk: Buffer | string) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.byteLength;
        if (totalBytes > maxResponseBytes) {
          res.resume();
          req.destroy();
          finishReject(
            new OutboundHttpError(
              'RESPONSE_TOO_LARGE',
              'Outbound HTTP response exceeds maximum allowed size',
            ),
          );
          return;
        }
        chunks.push(buf);
      });

      res.on('end', () => {
        if (settled) return;
        const fullBody = Buffer.concat(chunks, totalBytes);
        finishResolve({
          status,
          headers: res.headers,
          body: fullBody,
          text: () => fullBody.toString('utf8'),
          json: () => JSON.parse(fullBody.toString('utf8')) as unknown,
        });
      });

      res.on('error', (err) => {
        finishReject(
          new OutboundHttpError('NETWORK_ERROR', 'Outbound HTTP response stream failed', err.message),
        );
      });
    });

    req.end(bodyBuf);
  });
}
