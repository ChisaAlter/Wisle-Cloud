import WebSocket from 'ws';
import { AppError } from '../../shared/errors.js';
import type { ExecutionContext } from '../identity/service.js';

export type MuxScope = Pick<ExecutionContext, 'spaceId' | 'actorUserId' | 'executionOwnerId' | 'role'>;
type Cleanup = () => void;
type Payload = Record<string, unknown>;
export interface UpstreamMuxInput extends MuxScope {
  upstreamBaseUrl: string;
  signal: AbortSignal;
  onFrame(frame: {
    rpcId: string;
    envelope: { type: 'server-request'; rpcId: string; payload: Payload };
  }): void;
  onError?(err: Error): void;
}

// One scope owns both pending and active resources. Replacing it invalidates
// callbacks immediately, including subscriptions still waiting for the runner.
export class MobileMuxLease {
  private readonly controller = new AbortController();
  readonly signal = this.controller.signal;
  private readonly cleanup: Cleanup[] = [];
  private backlog: string[] | undefined = [];
  private bytes = 0;
  private resume!: () => void;
  readonly ready = new Promise<void>(resolve => { this.resume = resolve; });

  constructor(readonly spaceId: string, private readonly send: (message: string) => void) {}

  async prepare(work: Promise<void>): Promise<void> {
    // Runtime startup can outlive this socket. Stop waiting as soon as a new
    // selection takes over, even if the runtime cannot cancel its own startup.
    await Promise.race([work, this.ready]);
    this.signal.throwIfAborted();
  }

  forward(payload: unknown): void {
    if (this.signal.aborted) return;
    const message = JSON.stringify({ type: 'dshd.host.mux.frame', spaceId: this.spaceId, payload });
    if (!this.backlog) return this.send(message);
    // Bound events arriving between the first subscription and the last
    // baseline. If they cannot all be replayed, require a new subscription.
    this.bytes += Buffer.byteLength(message);
    if (this.bytes > 4 * 1024 * 1024) return this.stop();
    this.backlog.push(message);
  }

  activate(): void {
    this.signal.throwIfAborted();
    const messages = this.backlog;
    if (!messages) return;
    this.backlog = undefined;
    for (const message of messages) this.send(message);
    this.resume();
  }

  use(dispose: Cleanup): void {
    if (this.signal.aborted) dispose();
    else this.cleanup.push(dispose);
  }

  stop(): void {
    if (this.signal.aborted) return;
    this.controller.abort();
    this.backlog = undefined;
    this.resume();
    for (const dispose of this.cleanup.splice(0).reverse()) dispose();
  }
}

function toWsBaseUrl(httpBaseUrl: string): string {
  const parsed = new URL(httpBaseUrl);
  parsed.protocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  return parsed.toString().replace(/\/+$/, '');
}

function isChunkPayload(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object') return false;
  const rec = obj as Record<string, unknown>;
  if (rec.type === 'assistant/chunk') return true;
  if (rec.payload && typeof rec.payload === 'object') {
    const inner = rec.payload as Record<string, unknown>;
    if (inner.type === 'assistant/chunk') return true;
  }
  if (rec.envelope && typeof rec.envelope === 'object') {
    const env = rec.envelope as Record<string, unknown>;
    if (env.payload && typeof env.payload === 'object') {
      if ((env.payload as Record<string, unknown>).type === 'assistant/chunk') return true;
    }
  }
  return false;
}

function unavailable() {
  return new AppError({
    code: 'RUNTIME_UNAVAILABLE', status: 503, message: 'Cloud runtime event stream unavailable',
  });
}

function forward(input: UpstreamMuxInput, rec: Payload, nextId: () => number): void {
  if (isChunkPayload(rec)) return;
  const prefix = `cloud::${input.spaceId}::`;
  const rpcId = typeof rec.rpcId === 'string' && rec.rpcId.startsWith(prefix)
    ? rec.rpcId : prefix + 'up_' + nextId();
  const data = (rec.envelope as Payload | undefined)?.payload;
  const payload = data && typeof data === 'object' ? data as Payload : rec;
  input.onFrame({ rpcId, envelope: { type: 'server-request', rpcId, payload } });
}

const streams = [
  { streamId: 'mob_events', endpoint: '$events', initial: 'ready' },
  { streamId: 'mob_control', endpoint: 'session/control', initial: 'baseline' },
  { streamId: 'mob_workspace', endpoint: 'workspace/follow', initial: 'baseline' },
];

// The WebSocket opening only proves that the transport exists. Each
// subscription must be installed before a session mutation can run.
export function subscribeUpstreamMux(input: UpstreamMuxInput, nextId: () => number): Promise<Cleanup> {
  const { signal } = input;
  if (signal.aborted) return Promise.reject(unavailable());
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${toWsBaseUrl(input.upstreamBaseUrl)}/api/remote.mux`, {
      headers: {
        'x-wisle-space-id': input.spaceId,
        'x-wisle-actor-user-id': input.actorUserId,
        'x-wisle-execution-owner-id': input.executionOwnerId,
        'x-wisle-role': input.role,
      },
    });
    const pending = new Map(streams.map(({ streamId, initial }) => [streamId, initial]));
    let stopped = false;
    const timeout = setTimeout(fail, 10_000);
    function stop() {
      if (stopped) return;
      stopped = true;
      clearTimeout(timeout);
      signal.removeEventListener('abort', stop);
      if (pending.size) reject(unavailable());
      if (ws.readyState === WebSocket.OPEN) ws.close(1000, 'MUX_UNSUBSCRIBE');
      else if (ws.readyState === WebSocket.CONNECTING) ws.terminate();
    }
    function fail() {
      if (stopped) return;
      stop();
      if (!pending.size) input.onError?.(unavailable());
    }
    signal.addEventListener('abort', stop, { once: true });
    ws.on('error', fail);
    ws.once('close', fail);
    ws.once('open', () => {
      if (stopped) return;
      for (const { streamId, endpoint } of streams) {
        ws.send(JSON.stringify({ type: 'open', streamId, endpoint, payload: { args: {} } }),
          error => { if (error) fail(); });
      }
    });
    ws.on('message', raw => {
      if (stopped) return;
      try {
        const frame = JSON.parse(raw.toString('utf8')) as Payload;
        if (!frame || typeof frame !== 'object' || Array.isArray(frame)) return fail();
        if (frame.type === 'mux/ready') return;
        const { streamId, type } = frame;
        const stream = streams.find(item => item.streamId === streamId);
        if (stream && (type === 'error' || type === 'end' || type === 'cancel')) return fail();
        const expected = stream && pending.get(stream.streamId);
        const initial = expected && type === 'item' && (frame.value as Payload | undefined)?.type === expected;
        // Consume the ready frame here. Apply both data baselines before
        // acknowledging readiness, including any synchronous cache writes.
        if (!(streamId === 'mob_events' && initial)) forward(input, frame, nextId);
        if (stopped || !stream || !initial) return;
        pending.delete(stream.streamId);
        if (!pending.size) {
          clearTimeout(timeout);
          resolve(stop);
        }
      } catch {
        fail();
      }
    });
  });
}
