import { randomBytes, randomUUID } from 'node:crypto';
import { AppError, type ErrorCode } from '../../shared/errors.js';
import { isValidMachineId, parsePeerId } from '../../shared/peer-id.js';
import type { LiveShareService } from '../live-share/service.js';
import type { PeerRpcResult } from '../live-share/types.js';
import type { DevicesService, PublicDeviceView } from './service.js';

export interface DeviceAgentContext {
  actorUserId: string;
  spaceId: string;
}

export interface DispatchDeviceAgentInput {
  deviceId?: string;
  machineId?: string;
  cwd?: string;
  workspaceId?: string;
  task: string;
  model?: string;
  provider?: string;
  sessionId?: string;
  clientRequestId?: string;
  waitTimeoutMs?: number;
  includeLogs?: boolean;
}

export interface DeviceAgentStatusInput {
  taskId?: string;
  deviceId?: string;
  sessionId?: string;
  waitTimeoutMs?: number;
  includeLogs?: boolean;
}

export interface DeviceAgentCancelInput {
  taskId?: string;
  deviceId?: string;
  sessionId?: string;
}

interface DeviceAgentDeps {
  devicesService: DevicesService;
  liveShare: LiveShareService;
  now?: () => number;
}

interface ResolvedTarget {
  deviceId: string;
  machineId: string;
  name: string;
  platform: string;
}

interface TaskRecord {
  taskId: string;
  actorUserId: string;
  spaceId: string;
  deviceId: string;
  machineId: string;
  sessionId: string;
  platform: string;
  deviceName: string;
  cwd: string | null;
  model: string | null;
  provider: string | null;
  clientRequestId: string;
  baselineSeq: number;
  startedAtMs: number;
  updatedAtMs: number;
}

type PeerFailure = { ok: false; code: ErrorCode; status: number; message: string; retryable: boolean };
type PeerSuccess = { ok: true; value: Record<string, unknown> };

const MAX_TASK_RECORDS = 512;
const TASK_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_ASSISTANT_TEXT_BYTES = 6 * 1024;
const MAX_LOG_ENTRIES = 12;
const MAX_LOG_LINE_BYTES = 360;
const MAX_SUMMARY_BYTES = 800;
const DEFAULT_PAGE_LIMIT = 80;
const MAX_WAIT_TIMEOUT_MS = 600_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function devicePlatformLabel(platform: string | undefined | null): string {
  switch ((platform || '').toLowerCase()) {
    case 'win32':
    case 'windows':
      return 'Windows';
    case 'darwin':
    case 'macos':
      return 'Mac';
    case 'linux':
      return 'Linux';
    default:
      return platform?.trim() || '桌面';
  }
}

function truncateUtf8(text: string, maxBytes: number): { text: string; truncated: boolean } {
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return { text, truncated: false };
  let out = '';
  let used = 0;
  for (const ch of text) {
    const bytes = Buffer.byteLength(ch, 'utf8');
    if (used + bytes > maxBytes) break;
    out += ch;
    used += bytes;
  }
  return { text: out, truncated: true };
}

function cleanStr(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function localIdFromPeer(value: unknown, machineId: string): string {
  const raw = cleanStr(value);
  if (!raw) return '';
  const parsed = parsePeerId(raw);
  if (!parsed) return raw;
  return parsed.machineId === machineId ? parsed.localRawId : raw;
}

function extractMessageContentText(content: unknown): string {
  if (typeof content === 'string') return content.trim();
  if (!Array.isArray(content)) return '';
  const parts: string[] = [];
  for (const block of content) {
    if (isRecord(block) && typeof block.text === 'string' && block.text.length > 0) {
      parts.push(block.text);
    }
  }
  return parts.join('\n').trim();
}

function extractToolInputSummary(data: Record<string, unknown>): string {
  const name = cleanStr(data.name) || 'tool';
  let argsText = '';
  if (typeof data.arguments === 'string') {
    try {
      const parsed = JSON.parse(data.arguments);
      if (isRecord(parsed)) {
        const cmd = cleanStr(parsed.command) || cleanStr(parsed.cmd) || cleanStr(parsed.file_path) || cleanStr(parsed.path);
        argsText = cmd || JSON.stringify(parsed);
      } else {
        argsText = String(parsed ?? '');
      }
    } catch {
      argsText = data.arguments;
    }
  } else if (isRecord(data.input) || isRecord(data.args)) {
    const input = (isRecord(data.input) ? data.input : data.args) as Record<string, unknown>;
    argsText = cleanStr(input.command) || cleanStr(input.cmd) || JSON.stringify(input);
  }
  const line = `${name}: ${argsText}`.trim();
  return truncateUtf8(line, MAX_LOG_LINE_BYTES).text;
}

function delay(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    timer.unref?.();
    const onAbort = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export class DeviceAgentService {
  private readonly devicesService: DevicesService;
  private readonly liveShare: LiveShareService;
  private readonly now: () => number;
  private readonly tasks = new Map<string, TaskRecord>();

  constructor(deps: DeviceAgentDeps) {
    this.devicesService = deps.devicesService;
    this.liveShare = deps.liveShare;
    this.now = deps.now ?? (() => Date.now());
  }

  private pruneTasks(): void {
    const cutoff = this.now() - TASK_TTL_MS;
    for (const [taskId, record] of this.tasks.entries()) {
      if (record.updatedAtMs < cutoff) this.tasks.delete(taskId);
    }
    while (this.tasks.size > MAX_TASK_RECORDS) {
      const oldestKey = this.tasks.keys().next().value as string | undefined;
      if (!oldestKey) break;
      this.tasks.delete(oldestKey);
    }
  }

  private rememberTask(record: TaskRecord): void {
    this.tasks.set(record.taskId, record);
    this.pruneTasks();
  }

  private listOwnedDevices(ctx: DeviceAgentContext): PublicDeviceView[] {
    const rows = this.devicesService.listDevices(ctx.actorUserId, ctx.spaceId, { includeRevoked: false });
    return rows.filter((d) => d.ownerUserId === ctx.actorUserId && d.spaceId === ctx.spaceId && !d.revoked);
  }

  private resolveTarget(ctx: DeviceAgentContext, selector: { deviceId?: string; machineId?: string }): PublicDeviceView | null {
    const deviceId = cleanStr(selector.deviceId);
    const machineId = cleanStr(selector.machineId);
    if (!deviceId && !machineId) return null;
    const devices = this.listOwnedDevices(ctx);
    return (
      devices.find(
        (d) =>
          (!deviceId || d.deviceId === deviceId || d.id === deviceId) &&
          (!machineId || d.machineId === machineId),
      ) ?? null
    );
  }

  private targetRef(device: PublicDeviceView): ResolvedTarget {
    return {
      deviceId: device.deviceId,
      machineId: device.machineId || '',
      name: device.name || device.hostname || device.deviceId,
      platform: device.platform,
    };
  }

  private mapPeerFailure(target: ResolvedTarget, error: { code?: string; message?: string; retryable?: boolean } | undefined): PeerFailure {
    const rawCode = cleanStr(error?.code);
    const rawMessage = cleanStr(error?.message);
    const label = devicePlatformLabel(target.platform);
    const where = `${label} 设备「${target.name}」`;
    const offlineCodes = new Set(['peer/offline', 'PEER_OFFLINE', 'DEVICE_OFFLINE']);
    if (offlineCodes.has(rawCode)) {
      return { ok: false, code: 'DEVICE_OFFLINE', status: 503, retryable: true, message: `${where}当前离线或设备隧道已断开` };
    }
    if (rawCode === 'CLOUD_SHARE_DISABLED' || rawCode === 'CLOUD_SHARE_SPACE_MISMATCH') {
      return { ok: false, code: 'CLOUD_SHARE_DISABLED', status: 403, retryable: false, message: `${where}未开启云端共享或不在个人共享空间` };
    }
    if (rawCode === 'DEVICE_TRUST_DENIED' || rawCode === 'CLOUD_SHARE_ACTOR_MISMATCH') {
      return { ok: false, code: 'DEVICE_TRUST_DENIED', status: 403, retryable: false, message: `${where}拒绝了本次远程子代理调用（${rawMessage || '权限受限'}）` };
    }
    if (rawCode === 'EXCLUDED_LOCAL_ONLY') {
      return { ok: false, code: 'EXCLUDED_LOCAL_ONLY', status: 403, retryable: false, message: `${where}上目标会话或目录已被本机排除规则设为仅本地` };
    }
    if (rawCode === 'SENSITIVE_PATH_BLOCKED' || rawMessage.includes('workspace-authority')) {
      return { ok: false, code: 'VALIDATION_ERROR', status: 400, retryable: false, message: `目标目录不在${where}已授权的工作区内` };
    }
    if (rawCode === 'DEVICE_RPC_CANCELLED') {
      return { ok: false, code: 'DEVICE_RPC_CANCELLED', status: 409, retryable: false, message: `${where}的子代理请求已取消` };
    }
    if (rawCode === 'SESSION_NOT_FOUND' || rawCode === 'session/not-found' || rawCode === 'gateway/not-found') {
      return { ok: false, code: 'SESSION_NOT_FOUND', status: 404, retryable: false, message: `${where}上未找到对应的子代理会话` };
    }
    if (rawCode === 'VALIDATION_ERROR' || rawCode === 'gateway/bad-request') {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        status: 400,
        retryable: false,
        message: rawMessage ? `${where}: ${rawMessage}` : `${where}拒绝了无效的请求参数`,
      };
    }
    const safeDetail =
      rawMessage && !/internal server error/i.test(rawMessage)
        ? truncateUtf8(rawMessage.replace(/INTERNAL_ERROR/g, '执行失败'), 300).text
        : '目标设备执行子代理请求失败';
    return {
      ok: false,
      code: 'DEVICE_RPC_FAILED',
      status: rawCode === 'RATE_LIMITED' ? 429 : 502,
      retryable: rawCode === 'RATE_LIMITED' || Boolean(error?.retryable),
      message: `${where}: ${safeDetail}`,
    };
  }

  private async callPeer(
    ctx: DeviceAgentContext,
    target: ResolvedTarget,
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<PeerSuccess | PeerFailure> {
    let res: PeerRpcResult;
    try {
      res = await this.liveShare.routePeerRpc({
        actorUserId: ctx.actorUserId,
        spaceId: ctx.spaceId,
        machineId: target.machineId,
        method,
        params,
        timeoutMs,
        signal,
      });
    } catch (err) {
      return this.mapPeerFailure(target, {
        code: isRecord(err) && typeof err.code === 'string' ? err.code : undefined,
        message: err instanceof Error ? err.message : String(err),
      });
    }
    if (res.ok) {
      return { ok: true, value: isRecord(res.value) ? res.value : { value: res.value } };
    }
    return this.mapPeerFailure(target, res.error);
  }

  private async assertDeviceReady(device: PublicDeviceView): Promise<ResolvedTarget> {
    const target = this.targetRef(device);
    const label = devicePlatformLabel(device.platform);
    if (!device.online || !target.machineId || !isValidMachineId(target.machineId)) {
      throw new AppError({
        code: 'DEVICE_OFFLINE',
        status: 503,
        retryable: true,
        message: `${label} 设备「${target.name}」当前离线，无法派发子代理任务`,
      });
    }
    if (!device.cloudShareEnabled) {
      throw new AppError({
        code: 'CLOUD_SHARE_DISABLED',
        status: 403,
        retryable: false,
        message: `${label} 设备「${target.name}」未开启云端共享，无法连接本机执行环境`,
      });
    }
    return target;
  }

  private extractCatalogModels(rawValue: Record<string, unknown>): {
    models: Array<{ provider: string; model: string; label: string }>;
    modelCount: number;
    defaultModel: { provider: string; model: string } | null;
  } {
    const catalog = isRecord(rawValue.models) ? rawValue.models : rawValue;
    const groups = Array.isArray(catalog.groups) ? catalog.groups : [];
    const models: Array<{ provider: string; model: string; label: string }> = [];
    for (const group of groups) {
      if (!isRecord(group)) continue;
      const provider = cleanStr(group.id) || cleanStr(group.provider);
      if (!provider || !Array.isArray(group.models)) continue;
      for (const entry of group.models) {
        if (!isRecord(entry)) continue;
        const modelId = cleanStr(entry.id) || cleanStr(entry.model);
        if (!modelId) continue;
        models.push({ provider, model: modelId, label: cleanStr(entry.name) || cleanStr(entry.label) || modelId });
      }
    }
    const rawDefault = isRecord(catalog.default) ? catalog.default : isRecord(catalog.current) ? catalog.current : null;
    const defaultModel =
      rawDefault && cleanStr(rawDefault.provider) && cleanStr(rawDefault.model)
        ? { provider: cleanStr(rawDefault.provider), model: cleanStr(rawDefault.model) }
        : null;
    return { models, modelCount: models.length, defaultModel };
  }

  async listDevices(
    ctx: DeviceAgentContext,
    options: { includeModels?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const rows = this.listOwnedDevices(ctx);
    const workspaces = this.liveShare.listAggregatedWorkspaces(ctx.actorUserId, ctx.spaceId);
    const workspacesByMachine = new Map<string, Array<{ workspaceId: string; name: string; path: string }>>();
    for (const ws of workspaces) {
      const mid = cleanStr(ws.originMachineId);
      if (!mid) continue;
      const list = workspacesByMachine.get(mid) ?? [];
      if (list.length < 10 && cleanStr(ws.path)) {
        list.push({ workspaceId: ws.workspaceId, name: cleanStr(ws.title) || cleanStr(ws.path), path: cleanStr(ws.path) });
        workspacesByMachine.set(mid, list);
      }
    }

    const devices = await Promise.all(
      rows.map(async (row) => {
        const online = Boolean(row.online);
        const hasMachineId = Boolean(row.machineId && isValidMachineId(row.machineId));
        const ready = online && Boolean(row.cloudShareEnabled) && hasMachineId;
        const label = devicePlatformLabel(row.platform);
        const base = {
          deviceId: row.deviceId,
          machineId: row.machineId ?? null,
          name: row.name,
          hostName: row.hostname || row.name,
          platform: row.platform,
          platformLabel: label,
          arch: row.arch,
          online,
          cloudShareEnabled: Boolean(row.cloudShareEnabled),
          ready,
          status: online ? (ready ? 'ready' : 'share-disabled') : 'offline',
          capabilities: ready ? ['device-agent-session', 'model-catalog'] : [],
          workspaces: row.machineId ? (workspacesByMachine.get(row.machineId) ?? []) : [],
          models: [] as Array<{ provider: string; model: string; label: string }>,
          modelCount: 0,
          defaultModel: null as { provider: string; model: string } | null,
        };
        if (ready && options.includeModels !== false) {
          const target = this.targetRef(row);
          const catalog = await this.callPeer(ctx, target, 'host.session.catalog', {}, 8_000);
          if (catalog.ok) {
            const extracted = this.extractCatalogModels(catalog.value);
            base.models = extracted.models.slice(0, 30);
            base.modelCount = extracted.modelCount;
            base.defaultModel = extracted.defaultModel;
          }
        }
        return base;
      }),
    );

    return {
      ok: true,
      spaceId: ctx.spaceId,
      totalCount: devices.length,
      onlineCount: devices.filter((d) => d.online).length,
      readyCount: devices.filter((d) => d.ready).length,
      devices,
    };
  }

  private async resolveModelSelection(
    ctx: DeviceAgentContext,
    target: ResolvedTarget,
    device: PublicDeviceView,
    input: DispatchDeviceAgentInput,
  ): Promise<{ provider: string; model: string } | null> {
    let provider = cleanStr(input.provider);
    let model = cleanStr(input.model);
    if (!provider && !model) return null;
    if (model && !provider) {
      const slash = model.indexOf('/');
      if (slash > 0 && slash < model.length - 1) {
        provider = model.slice(0, slash);
        model = model.slice(slash + 1);
      }
    }
    if (!model) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: '指定 provider 时必须同时提供 model（可用 provider/model 格式）',
      });
    }
    if (!provider) {
      const catalog = await this.callPeer(ctx, target, 'host.session.catalog', {}, 8_000);
      if (catalog.ok) {
        const extracted = this.extractCatalogModels(catalog.value);
        const hit = extracted.models.find((m) => m.model === model) ?? null;
        if (hit) provider = hit.provider;
      }
    }
    if (!provider) {
      throw new AppError({
        code: 'MODEL_UNAVAILABLE',
        status: 400,
        message: `${devicePlatformLabel(device.platform)} 设备「${target.name}」上未找到模型「${model}」，请先用 wisle_device_agent_list 查看可用模型（provider/model）`,
      });
    }
    return { provider, model };
  }

  async dispatch(
    ctx: DeviceAgentContext,
    input: DispatchDeviceAgentInput,
    opts: { signal?: AbortSignal } = {},
  ): Promise<Record<string, unknown>> {
    const taskText = cleanStr(input.task);
    if (!taskText) {
      throw new AppError({ code: 'VALIDATION_ERROR', status: 400, message: 'task 不能为空' });
    }
    if (!cleanStr(input.deviceId) && !cleanStr(input.machineId)) {
      throw new AppError({ code: 'VALIDATION_ERROR', status: 400, message: '必须提供 deviceId 或 machineId 指定目标设备' });
    }
    const found = this.resolveTarget(ctx, input);
    if (!found) {
      throw new AppError({
        code: 'DEVICE_NOT_FOUND',
        status: 404,
        message: '指定的设备不存在、已移除或不属于当前空间',
      });
    }
    const target = await this.assertDeviceReady(found);
    const cwd = cleanStr(input.cwd);
    const workspaceId = cleanStr(input.workspaceId);
    const followUpSessionId = localIdFromPeer(input.sessionId, target.machineId);
    let sessionId = followUpSessionId;
    let createdNewSession = false;
    if (!sessionId) {
      createdNewSession = true;
      const createReq: Record<string, unknown> = {};
      if (cwd) createReq.cwd = cwd;
      if (workspaceId) createReq.workspaceId = workspaceId;
      const created = await this.callPeer(ctx, target, 'host.session.create', { request: createReq }, 20_000);
      if (!created.ok) {
        throw new AppError({
          code: created.code === 'DEVICE_RPC_FAILED' ? 'SESSION_CREATE_FAILED' : created.code,
          status: created.status,
          retryable: created.retryable,
          message: `在${devicePlatformLabel(found.platform)} 设备「${target.name}」上创建子代理会话失败：${created.message}`,
        });
      }
      sessionId = localIdFromPeer(created.value.sessionId ?? created.value.id, target.machineId);
      if (!sessionId) {
        throw new AppError({
          code: 'SESSION_CREATE_FAILED',
          status: 502,
          retryable: true,
          message: `${devicePlatformLabel(found.platform)} 设备「${target.name}」未返回有效的子代理会话 ID`,
        });
      }
    }

    if (createdNewSession) {
      const title = `device-agent: ${truncateUtf8(taskText.replace(/\s+/g, ' '), 72).text}`;
      await this.callPeer(ctx, target, 'host.session.rename', { request: { sessionId, title } }, 8_000);
    }

    const beforePage = await this.callPeer(ctx, target, 'host.session.page', { sessionId, maxMessages: 1 }, 10_000, opts.signal);
    if (!beforePage.ok) {
      throw new AppError({
        code: beforePage.code,
        status: beforePage.status,
        retryable: beforePage.retryable,
        message: beforePage.message,
      });
    }
    const baselineSeq = typeof beforePage.value.cursor === 'number' ? beforePage.value.cursor : -1;

    const modelSel = await this.resolveModelSelection(ctx, target, found, input);
    if (modelSel) {
      const selected = await this.callPeer(
        ctx,
        target,
        'host.session.selectModel',
        { request: { sessionId, provider: modelSel.provider, model: modelSel.model, saveAsDefault: false } },
        15_000,
      );
      if (!selected.ok) {
        throw new AppError({
          code: selected.code === 'DEVICE_RPC_FAILED' ? 'MODEL_SELECT_FAILED' : selected.code,
          status: selected.status,
          retryable: selected.retryable,
          message: `在${devicePlatformLabel(found.platform)} 设备「${target.name}」上选择模型 ${modelSel.provider}/${modelSel.model} 失败：${selected.message}`,
        });
      }
    }

    const instruction =
      '请在本机当前项目目录中完成以下任务：直接执行所需的编译、测试或构建命令，定位并修复问题后重新验证，最后简明汇报结论（执行的命令、通过与否、关键输出摘要、修改的文件）。\n\n任务内容：\n' +
      taskText;
    const clientRequestId = cleanStr(input.clientRequestId) || randomUUID();
    const prompted = await this.callPeer(
      ctx,
      target,
      'host.session.prompt',
      {
        request: {
          sessionId,
          content: [{ type: 'text', text: instruction }],
        },
        clientRequestId,
      },
      20_000,
    );
    if (!prompted.ok) {
      throw new AppError({
        code: prompted.code === 'DEVICE_RPC_FAILED' ? 'SESSION_PROMPT_FAILED' : prompted.code,
        status: prompted.status,
        retryable: prompted.retryable,
        message: `向${devicePlatformLabel(found.platform)} 设备「${target.name}」派发任务失败：${prompted.message}`,
      });
    }

    const nowMs = this.now();
    const record: TaskRecord = {
      taskId: `dt_${randomBytes(12).toString('hex')}`,
      actorUserId: ctx.actorUserId,
      spaceId: ctx.spaceId,
      deviceId: target.deviceId,
      machineId: target.machineId,
      sessionId,
      platform: found.platform,
      deviceName: target.name,
      cwd: cwd || null,
      model: modelSel?.model ?? null,
      provider: modelSel?.provider ?? null,
      clientRequestId,
      baselineSeq,
      startedAtMs: nowMs,
      updatedAtMs: nowMs,
    };
    this.rememberTask(record);
    return this.pollRecord(record, { waitTimeoutMs: input.waitTimeoutMs, includeLogs: input.includeLogs }, opts.signal);
  }

  private resolveRecord(ctx: DeviceAgentContext, input: DeviceAgentStatusInput | DeviceAgentCancelInput): TaskRecord | null {
    this.pruneTasks();
    const taskId = cleanStr(input.taskId);
    if (taskId) {
      const rec = this.tasks.get(taskId);
      if (!rec || rec.actorUserId !== ctx.actorUserId || rec.spaceId !== ctx.spaceId) return null;
      return rec;
    }
    const sessionId = cleanStr(input.sessionId);
    const deviceId = cleanStr(input.deviceId);
    if (!sessionId) return null;
    const localSessionId = deviceId
      ? (() => {
          const dev = this.listOwnedDevices(ctx).find((d) => d.deviceId === deviceId);
          return localIdFromPeer(sessionId, dev?.machineId || '');
        })()
      : sessionId;
    const candidates: TaskRecord[] = [];
    for (const rec of this.tasks.values()) {
      if (rec.actorUserId !== ctx.actorUserId || rec.spaceId !== ctx.spaceId) continue;
      if (rec.sessionId !== localSessionId && rec.sessionId !== sessionId) continue;
      if (deviceId && rec.deviceId !== deviceId) continue;
      candidates.push(rec);
    }
    return candidates.length === 1 ? candidates[0]! : null;
  }

  async status(
    ctx: DeviceAgentContext,
    input: DeviceAgentStatusInput,
    opts: { signal?: AbortSignal } = {},
  ): Promise<Record<string, unknown>> {
    let record = this.resolveRecord(ctx, input);
    if (!record && cleanStr(input.sessionId)) {
      // Support status lookup by sessionId even if the in-memory ledger entry was evicted:
      // requires a verified owned device and reads history passively.
      const sessionIdRaw = cleanStr(input.sessionId);
      const candidateDevices = input.deviceId
        ? [this.resolveTarget(ctx, { deviceId: input.deviceId })].filter((d): d is PublicDeviceView => Boolean(d))
        : this.listOwnedDevices(ctx);
      for (const dev of candidateDevices) {
        if (!dev.online || !dev.cloudShareEnabled || !dev.machineId) continue;
        const target = this.targetRef(dev);
        const localSessionId = localIdFromPeer(sessionIdRaw, target.machineId);
        const check = await this.callPeer(ctx, target, 'host.session.page', { sessionId: localSessionId, maxMessages: 1 }, 10_000);
        if (check.ok) {
          record = {
            taskId: `dt_${randomBytes(12).toString('hex')}`,
            actorUserId: ctx.actorUserId,
            spaceId: ctx.spaceId,
            deviceId: target.deviceId,
            machineId: target.machineId,
            sessionId: localSessionId,
            platform: dev.platform,
            deviceName: target.name,
            cwd: null,
            model: null,
            provider: null,
            clientRequestId: '',
            baselineSeq: -1,
            startedAtMs: this.now(),
            updatedAtMs: this.now(),
          };
          break;
        }
      }
      if (record) this.rememberTask(record);
    }
    if (!record) {
      throw new AppError({
        code: 'DEVICE_AGENT_TASK_NOT_FOUND',
        status: 404,
        message: '未找到对应的设备子代理任务，请确认 taskId 或提供 deviceId + sessionId',
      });
    }
    return this.pollRecord(record, { waitTimeoutMs: input.waitTimeoutMs, includeLogs: input.includeLogs }, opts.signal);
  }

  async cancel(ctx: DeviceAgentContext, input: DeviceAgentCancelInput): Promise<Record<string, unknown>> {
    let record = this.resolveRecord(ctx, input);
    if (!record && cleanStr(input.deviceId) && cleanStr(input.sessionId)) {
      const dev = this.resolveTarget(ctx, { deviceId: input.deviceId });
      if (dev && dev.machineId) {
        const localSessionId = localIdFromPeer(input.sessionId, dev.machineId);
        record = {
          taskId: `dt_${randomBytes(12).toString('hex')}`,
          actorUserId: ctx.actorUserId,
          spaceId: ctx.spaceId,
          deviceId: dev.deviceId,
          machineId: dev.machineId,
          sessionId: localSessionId,
          platform: dev.platform,
          deviceName: dev.name,
          cwd: null,
          model: null,
          provider: null,
          clientRequestId: '',
          baselineSeq: -1,
          startedAtMs: this.now(),
          updatedAtMs: this.now(),
        };
      }
    }
    if (!record) {
      throw new AppError({
        code: 'DEVICE_AGENT_TASK_NOT_FOUND',
        status: 404,
        message: '未找到对应的设备子代理任务',
      });
    }
    const target: ResolvedTarget = {
      deviceId: record.deviceId,
      machineId: record.machineId,
      name: record.deviceName,
      platform: record.platform,
    };
    const res = await this.callPeer(ctx, target, 'host.session.cancel', { request: { sessionId: record.sessionId } }, 15_000);
    if (!res.ok) {
      throw new AppError({ code: res.code, status: res.status, retryable: res.retryable, message: res.message });
    }
    return {
      ok: true,
      taskId: record.taskId,
      sessionId: record.sessionId,
      deviceId: record.deviceId,
      status: 'cancel_requested',
      message: `已向${devicePlatformLabel(record.platform)} 设备「${record.deviceName}」发送取消指令`,
    };
  }

  private async pollRecord(
    record: TaskRecord,
    options: { waitTimeoutMs?: number; includeLogs?: boolean },
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const waitBudget = Number.isFinite(options.waitTimeoutMs)
      ? Math.min(MAX_WAIT_TIMEOUT_MS, Math.max(0, Math.trunc(options.waitTimeoutMs as number)))
      : 0;
    const deadline = Date.now() + waitBudget;
    let snapshot = await this.inspectTask(record, options.includeLogs !== false, signal);
    while (!signal?.aborted && snapshot.status === 'running' && waitBudget > 0 && Date.now() < deadline) {
      const remaining = deadline - Date.now();
      const continued = await delay(Math.min(2_000, remaining), signal);
      if (!continued) break;
      snapshot = await this.inspectTask(record, options.includeLogs !== false, signal);
    }
    record.updatedAtMs = this.now();
    const timedOutWaiting = snapshot.status === 'running' && waitBudget > 0 && Date.now() >= deadline;
    return {
      ...snapshot,
      timedOutWaiting,
      ...(timedOutWaiting
        ? { hint: '等待窗口结束，设备子代理仍在执行；请稍后使用 taskId 调用 wisle_device_agent_status 继续获取结果' }
        : {}),
    };
  }

  private async inspectTask(record: TaskRecord, includeLogs: boolean, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const target: ResolvedTarget = {
      deviceId: record.deviceId,
      machineId: record.machineId,
      name: record.deviceName,
      platform: record.platform,
    };
    const sourceDevice = {
      deviceId: record.deviceId,
      machineId: record.machineId,
      name: record.deviceName,
      platform: record.platform,
      platformLabel: devicePlatformLabel(record.platform),
    };
    const base = {
      taskId: record.taskId,
      sessionId: record.sessionId,
      deviceId: record.deviceId,
      machineId: record.machineId,
      platform: record.platform,
      sourceDevice,
      cwd: record.cwd,
      model: record.model,
      provider: record.provider,
      startedAtMs: record.startedAtMs,
    };
    const page = await this.callPeer(
      this.pageContext(record),
      target,
      'host.session.page',
      { sessionId: record.sessionId, maxMessages: DEFAULT_PAGE_LIMIT },
      10_000,
      signal,
    );
    if (!page.ok) {
      const transientOffline = page.code === 'DEVICE_OFFLINE' || page.code === 'CLOUD_SHARE_DISABLED';
      return {
        ...base,
        ok: false,
        status: transientOffline ? 'offline' : 'failed',
        code: page.code,
        message: page.message,
        summary: page.message,
        resultText: '',
        logs: [],
        retryable: transientOffline || page.retryable,
      };
    }

    const records = Array.isArray(page.value.records) ? page.value.records : [];
    const events: Array<{ seq: number; type: string; data: Record<string, unknown>; time: number }> = [];
    for (const entry of records) {
      if (!isRecord(entry)) continue;
      const ev = isRecord(entry.event) ? entry.event : entry;
      const type = cleanStr(ev.type);
      const data = isRecord(ev.data) ? ev.data : {};
      const seq = typeof ev.seq === 'number' ? ev.seq : Number.NaN;
      if (type) events.push({ seq: Number.isFinite(seq) ? seq : -1, type, data, time: typeof ev.time === 'number' ? ev.time : 0 });
    }
    events.sort((a, b) => a.seq - b.seq);
    const fresh = events.filter((e) => e.seq > record.baselineSeq);

    // Pair our turn by its own turn/start after baselineSeq and matching turn/end (by turn number),
    // so a prior busy turn's turn/end or a later turn cannot mis-settle this task.
    let ourTurnStart: { seq: number; data: Record<string, unknown> } | null = null;
    for (const ev of fresh) {
      if (ev.type === 'turn/start') { ourTurnStart = ev; break; }
    }
    let ourTurnEnd: { seq: number; data: Record<string, unknown> } | null = null;
    if (ourTurnStart) {
      const startSeq = ourTurnStart.seq;
      const turnNum = ourTurnStart.data.turn;
      for (const ev of fresh) {
        if (ev.seq <= startSeq) continue;
        if (ev.type !== 'turn/end') continue;
        if (typeof turnNum === 'number' && typeof ev.data.turn === 'number' && ev.data.turn !== turnNum) continue;
        ourTurnEnd = ev;
        break;
      }
    }
    const turnWindow = ourTurnStart
      ? fresh.filter((e) => e.seq > ourTurnStart.seq && (!ourTurnEnd || e.seq <= ourTurnEnd.seq))
      : [];

    let lastAssistantRaw = '';
    let lastEventTimeMs = 0;
    const logs: string[] = [];
    for (const ev of turnWindow) {
      if (ev.time) lastEventTimeMs = Math.max(lastEventTimeMs, ev.time);
      if (ev.type === 'assistant/message') {
        const msg = isRecord(ev.data.message) ? ev.data.message : ev.data;
        const text = extractMessageContentText(msg.content);
        if (text) lastAssistantRaw = text;
      } else if (ev.type === 'tool/call' && includeLogs) {
        logs.push(extractToolInputSummary(ev.data));
      } else if (ev.type === 'tool/result' && includeLogs) {
        const msg = isRecord(ev.data.message) ? ev.data.message : null;
        const text = msg ? extractMessageContentText(msg.content) : extractMessageContentText(ev.data.content);
        const prefix = msg?.isError === true || ev.data.isError === true ? '命令/工具错误输出' : '工具输出';
        if (text) logs.push(`${prefix}: ${truncateUtf8(text.replace(/\s+/g, ' ').trim(), MAX_LOG_LINE_BYTES).text}`);
      }
    }

    const settled = Boolean(ourTurnEnd);
    const reason = ourTurnEnd && isRecord(ourTurnEnd.data.reason) ? ourTurnEnd.data.reason : {};
    const reasonKind = cleanStr(reason.kind).toLowerCase();
    const cappedAssistant = truncateUtf8(lastAssistantRaw, MAX_ASSISTANT_TEXT_BYTES);
    const cappedLogs = logs.slice(-MAX_LOG_ENTRIES);

    let status = 'running';
    let ok = true;
    let code = 'RUNNING';
    let message = '设备子代理正在本机执行任务';
    if (settled) {
      if (reasonKind === 'completed') {
        status = 'completed';
        code = 'COMPLETED';
        ok = true;
        message = '设备子代理已完成任务';
      } else if (reasonKind === 'aborted' || reasonKind === 'interrupted' || reasonKind === 'cancelled') {
        status = 'cancelled';
        code = 'CANCELLED';
        ok = false;
        message = '设备子代理任务已取消或中断';
      } else {
        status = 'failed';
        code = 'TASK_FAILED';
        ok = false;
        const failure = isRecord(reason.error) && typeof reason.error.message === 'string' ? reason.error.message : cleanStr(reason.message);
        message = failure
          ? `设备子代理执行失败：${truncateUtf8(failure, 240).text}`
          : '设备子代理任务执行失败，请查看 resultText 与 logs 排查';
      }
    }

    const statusLabel =
      status === 'completed' ? '已完成' : status === 'failed' ? '失败' : status === 'cancelled' ? '已取消' : '进行中';
    const summaryText = lastAssistantRaw
      ? truncateUtf8(`${sourceDevice.platformLabel}「${record.deviceName}」${statusLabel}：${lastAssistantRaw}`, MAX_SUMMARY_BYTES).text
      : `${sourceDevice.platformLabel}「${record.deviceName}」${statusLabel}：${message}`;

    return {
      ...base,
      ok,
      status,
      phase: status === 'running' ? (ourTurnStart ? 'running' : 'queued') : status,
      code,
      message,
      summary: summaryText,
      resultText: cappedAssistant.text,
      resultTruncated: cappedAssistant.truncated,
      logs: includeLogs ? cappedLogs : [],
      lastEventTimeMs: lastEventTimeMs || null,
      retryable: status === 'failed' || status === 'offline',
    };
  }

  private pageContext(record: TaskRecord): DeviceAgentContext {
    return { actorUserId: record.actorUserId, spaceId: record.spaceId };
  }
}
