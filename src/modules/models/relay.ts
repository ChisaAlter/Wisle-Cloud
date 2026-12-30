import { randomUUID } from 'node:crypto';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { ActiveDeviceConnection as Device, DeviceTunnelRegistry } from '../devices/registry.js';

const text = z.string().min(1).max(512);
const model = z.object({
  relayKey: z.string().min(1).max(1538),
  providerKind: text.regex(/^[\w.-]+$/),
  modelId: text,
  label: text,
  sourceDeviceId: text,
  capabilities: z.object({ stream: z.boolean() }),
});
const payload = z.object({
  messages: z.array(z.unknown()).min(1),
  model: text.optional(),
  stream: z.boolean().optional(),
  temperature: z.number().optional(),
  top_p: z.number().optional(),
  max_tokens: z.number().optional(),
  max_completion_tokens: z.number().optional(),
  stop: z.unknown(),
  tools: z.unknown(),
  tool_choice: z.unknown(),
  parallel_tool_calls: z.unknown(),
  response_format: z.unknown(),
  stream_options: z.unknown(),
  reasoning_effort: z.unknown(),
  frequency_penalty: z.unknown(),
  presence_penalty: z.unknown(),
  seed: z.unknown(),
  user: z.unknown(),
}).partial().required({ messages: true }).strict();
const frame = z.discriminatedUnion('type', [
  z.object({ type: z.literal('modelRelayRegister'), models: z.array(model).max(512) }),
  z.object({ type: z.literal('modelRelayList'), requestId: text }),
  z.object({
    type: z.literal('modelRelayRequest'), requestId: text, targetDeviceId: text,
    relayKey: model.shape.relayKey, modelId: text, payload,
  }),
  z.object({
    type: z.literal('modelRelayResponse'), requestId: text, done: z.boolean(),
    delta: z.record(z.string(), z.unknown()).optional(), error: text.optional(),
  }),
]);

interface Pending {
  source: Device;
  caller: Device;
  requestId: string;
  relayKey: string;
  timer: NodeJS.Timeout;
}

const offline = 'MODEL_SOURCE_OFFLINE';
const maxBytes = 4 * 1024 * 1024;

export class ModelRelay {
  private catalogs = new Map<Device, { seen: number; models: z.infer<typeof model>[] }>();
  private pending = new Map<string, Pending>();

  constructor(
    private registry: DeviceTunnelRegistry,
    private enabled: (user: string, space: string) => boolean,
    private limits: Pick<WisleCloudConfig, 'maxInFlightRpcsPerDevice' | 'maxGlobalInFlightRpcs'>,
    private now = Date.now,
  ) {}

  private active(device: Device) {
    return device.socket.readyState === 1 && this.registry.getConnection(device.deviceId) === device;
  }

  private send(device: Device, message: object) {
    if (!this.active(device)) return false;
    if (device.socket.bufferedAmount > maxBytes * 2) {
      device.socket.terminate();
      return false;
    }
    try {
      device.socket.send(JSON.stringify(message));
      return true;
    } catch {
      device.socket.terminate();
      return false;
    }
  }

  private fail(device: Device, requestId: string, error: string) {
    this.send(device, { type: 'modelRelayResponse', requestId, done: true, error });
  }

  private finish(id: string, error?: string) {
    const entry = this.pending.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.pending.delete(id);
    if (error) this.fail(entry.caller, entry.requestId, error);
  }

  disconnect(socket: WebSocket) {
    for (const device of this.catalogs.keys()) {
      if (device.socket === socket) this.catalogs.delete(device);
    }
    for (const [id, entry] of this.pending) {
      if (entry.caller.socket === socket) this.finish(id);
      else if (entry.source.socket === socket) this.finish(id, offline);
    }
  }

  disable(user: string, space: string) {
    for (const device of this.catalogs.keys()) {
      if (device.ownerUserId === user && device.spaceId === space) this.catalogs.delete(device);
    }
    for (const [id, { source }] of this.pending) {
      if (source.ownerUserId === user && source.spaceId === space) this.finish(id, offline);
    }
  }

  private catalog(device: Device) {
    const catalog = this.catalogs.get(device);
    if (catalog && this.active(device) && this.now() - catalog.seen < 180_000) return catalog;
  }

  list(user: string, space: string) {
    const models = [];
    for (const device of this.catalogs.keys()) {
      if (device.ownerUserId !== user || device.spaceId !== space) continue;
      const catalog = this.catalog(device);
      if (!catalog) continue;
      const lastSeenAt = new Date(catalog.seen).toISOString();
      for (const item of catalog.models) models.push({ ...item, execution: 'relay', lastSeenAt });
    }
    return models;
  }

  handle(deviceId: string, socket: WebSocket, input: unknown, bytes: number) {
    const device = this.registry.getConnection(deviceId);
    if (!device || device.socket !== socket || !this.active(device)) return;
    const parsed = bytes <= maxBytes && frame.safeParse(input);
    if (!parsed || !parsed.success) {
      const req = z.object({ type: z.literal('modelRelayRequest'), requestId: text }).safeParse(input);
      if (req.success) this.fail(device, req.data.requestId, 'VALIDATION_ERROR');
      return;
    }
    const msg = parsed.data;
    const { ownerUserId: user, spaceId } = device;
    const allowed = this.enabled(user, spaceId);
    switch (msg.type) {
      case 'modelRelayList':
        this.send(device, { ...msg, models: allowed ? this.list(user, spaceId) : [] });
        return;
      case 'modelRelayRegister': {
        if (!allowed || msg.models.some(m => m.sourceDeviceId !== deviceId ||
          m.relayKey !== `${deviceId}:${m.providerKind}:${m.modelId}`)) return;
        if (msg.models.length) this.catalogs.set(device, { seen: this.now(), models: msg.models });
        else this.catalogs.delete(device);
        for (const [id, entry] of this.pending) {
          if (entry.source === device && !msg.models.some(m => m.relayKey === entry.relayKey)) {
            this.finish(id, offline);
          }
        }
        return;
      }
      case 'modelRelayRequest': {
        const source = this.registry.getConnection(msg.targetDeviceId);
        if (!allowed || !source || source.ownerUserId !== user || source.spaceId !== spaceId ||
          !this.catalog(source)?.models.some(m => m.relayKey === msg.relayKey && m.modelId === msg.modelId)) {
          return this.fail(device, msg.requestId, offline);
        }
        let inbound = 0;
        let outbound = 0;
        for (const entry of this.pending.values()) {
          if (entry.source === source) inbound++;
          if (entry.caller === device) {
            if (entry.requestId === msg.requestId) return;
            outbound++;
          }
        }
        if (this.pending.size >= this.limits.maxGlobalInFlightRpcs ||
          Math.max(inbound, outbound) >= this.limits.maxInFlightRpcsPerDevice) {
          return this.fail(device, msg.requestId, 'RATE_LIMITED');
        }
        const id = randomUUID();
        const timer = setTimeout(() => this.finish(id, 'MODEL_RELAY_TIMEOUT'), 120_000).unref();
        this.pending.set(id, { source, caller: device, requestId: msg.requestId, relayKey: msg.relayKey, timer });
        if (!this.send(source, {
          ...msg, requestId: id, actorUserId: user, spaceId, payload: { ...msg.payload, model: msg.modelId },
        })) this.finish(id, offline);
        return;
      }
      case 'modelRelayResponse': {
        const entry = this.pending.get(msg.requestId);
        if (entry?.source !== device) return;
        if (!allowed) return this.finish(msg.requestId, offline);
        const sent = this.send(entry.caller, { ...msg, requestId: entry.requestId, done: msg.done || !!msg.error });
        if (!sent || msg.done || msg.error) this.finish(msg.requestId);
      }
    }
  }
}
